//! Shared upstream DNS responses, including negative answers and stale revalidation.

use std::collections::HashMap;
use std::future::Future;
use std::io;
use std::num::NonZeroUsize;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use hickory_proto::op::{Message, Query, ResponseCode};
use hickory_proto::rr::{Record, RecordType};
use lru::LruCache;
use mahoro_common::arc::ArcCache;
use tokio::sync::watch;

use crate::resolver::{CacheAlgorithm, DnsError};

type PendingResult = Result<Arc<Message>, Arc<DnsError>>;
type PendingQuery = watch::Receiver<Option<PendingResult>>;

#[derive(Debug)]
struct Entry {
    response: Message,
    expires: Instant,
}

impl Entry {
    fn new(query: &Query, response: &Message, round_expiration: bool) -> Option<Self> {
        if response.metadata.truncation
            || response.signature.is_some()
            || (query.query_type() == RecordType::TXT
                && query.name().to_ascii().starts_with("_acme-challenge."))
        {
            return None;
        }
        let ttl = if response.metadata.response_code == ResponseCode::ServFail {
            5
        } else {
            response
                .answers
                .iter()
                .chain(&response.authorities)
                .chain(&response.additionals)
                .map(|record| record.ttl)
                .min()?
        };
        if ttl == 0 {
            return None;
        }
        let mut response = response.clone();
        // The DNS service adds an OPT record for the current client when needed.
        response.edns = None;
        let mut expires = Instant::now() + Duration::from_secs(u64::from(ttl));
        if round_expiration {
            // The reference ARC stores Unix-second deadlines.
            let now = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default();
            expires -= Duration::from_nanos(u64::from(now.subsec_nanos()));
        }
        Some(Self { response, expires })
    }

    fn answer(&self, now: Instant) -> (Message, bool) {
        let mut response = self.response.clone();
        let stale = now >= self.expires;
        let remaining = self.expires.saturating_duration_since(now).as_secs() as u32;
        for records in [
            response.answers.as_mut_slice(),
            response.authorities.as_mut_slice(),
            response.additionals.as_mut_slice(),
        ] {
            if stale {
                for record in records {
                    record.ttl = 1;
                }
            } else {
                age_section(records, remaining);
            }
        }
        (response, stale)
    }
}

fn age_section(records: &mut [Record], remaining: u32) {
    if let Some(min_ttl) = records.iter().map(|record| record.ttl).min() {
        let elapsed = min_ttl.saturating_sub(remaining);
        for record in records {
            record.ttl = record.ttl.saturating_sub(elapsed).max(1);
        }
    }
}

#[derive(Debug)]
enum Entries {
    Lru(LruCache<Query, Entry>),
    Arc(Box<ArcCache<Query, Entry>>),
}

impl Entries {
    fn get(&mut self, query: &Query) -> Option<&Entry> {
        match self {
            Self::Lru(cache) => cache.get(query),
            Self::Arc(cache) => cache.get(query),
        }
    }

    fn put(&mut self, query: Query, response: &Message) {
        if let Some(entry) = Entry::new(&query, response, matches!(self, Self::Arc(_))) {
            match self {
                Self::Lru(cache) => {
                    cache.put(query, entry);
                }
                Self::Arc(cache) => cache.put(query, entry),
            }
        }
    }

    fn clear(&mut self) {
        match self {
            Self::Lru(cache) => cache.clear(),
            Self::Arc(cache) => cache.clear(),
        }
    }
}

#[derive(Debug)]
struct State {
    entries: Entries,
    pending: HashMap<Query, PendingQuery>,
}

/// DNS responses and in-flight requests for one resolver instance.
#[derive(Debug)]
pub struct WireCache(Mutex<State>);

impl Default for WireCache {
    fn default() -> Self {
        Self::new(4096, CacheAlgorithm::Lru)
    }
}

impl WireCache {
    pub(crate) fn new(capacity: usize, algorithm: CacheAlgorithm) -> Self {
        let capacity = NonZeroUsize::new(capacity).unwrap_or(NonZeroUsize::new(4096).unwrap());
        Self(Mutex::new(State {
            entries: match algorithm {
                CacheAlgorithm::Lru => Entries::Lru(LruCache::new(capacity)),
                CacheAlgorithm::Arc => Entries::Arc(Box::new(ArcCache::new(capacity))),
            },
            pending: HashMap::new(),
        }))
    }

    pub(crate) fn clear(&self) {
        let mut state = self.0.lock().expect("DNS cache lock");
        state.entries.clear();
        state.pending.clear();
    }

    /// Return the response and whether it came from cache. Expired responses
    /// are available immediately while a single background request refreshes them.
    pub async fn exchange<F>(
        self: &Arc<Self>,
        query: &Query,
        fetch: impl FnOnce() -> F,
    ) -> Result<(Message, bool), DnsError>
    where
        F: Future<Output = Result<Message, DnsError>> + Send + 'static,
    {
        let (answer, mut pending) = {
            let mut state = self.0.lock().expect("DNS cache lock");
            let answer = match state
                .entries
                .get(query)
                .map(|entry| entry.answer(Instant::now()))
            {
                Some((answer, false)) => return Ok((answer, true)),
                stale => stale.map(|(answer, _)| answer),
            };
            // A dropped upstream task closes its channel without publishing a result.
            // A later request must start a new one, even when refreshing a stale answer.
            if state
                .pending
                .get(query)
                .is_some_and(|pending| pending.has_changed().is_err())
            {
                state.pending.remove(query);
            }
            let pending = state.pending.entry(query.clone()).or_insert_with(|| {
                let (result, pending) = watch::channel(None);
                let cache = self.clone();
                let key = query.clone();
                let upstream = fetch();
                let request = pending.clone();
                tokio::spawn(async move {
                    let answer = upstream.await.map(Arc::new).map_err(Arc::new);
                    cache.finish(key, &request, &answer);
                    result.send_replace(Some(answer));
                });
                pending
            });
            (answer, pending.clone())
        };
        if let Some(answer) = answer {
            return Ok((answer, true));
        }
        let response = pending
            .wait_for(Option::is_some)
            .await
            .map_err(io::Error::other)?;
        response
            .as_ref()
            .expect("DNS query finished")
            .as_ref()
            .map(|answer| ((**answer).clone(), false))
            .map_err(|error| DnsError::Shared(error.clone()))
    }

    fn finish(&self, key: Query, request: &PendingQuery, answer: &PendingResult) {
        let mut state = self.0.lock().expect("DNS cache lock");
        if state
            .pending
            .get(&key)
            .is_some_and(|pending| pending.same_channel(request))
        {
            state.pending.remove(&key);
            if let Ok(answer) = answer {
                state.entries.put(key, answer);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use hickory_proto::rr::Name;
    use tokio::sync::oneshot;

    use super::*;

    #[tokio::test]
    async fn default_resolver_caches_are_independent_and_share_one_stale_refresh() {
        use hickory_proto::rr::{RData, rdata::A};

        let key = Query::query(Name::from_ascii("device.test.").unwrap(), RecordType::A);
        let first = Arc::<WireCache>::default();
        let second = Arc::<WireCache>::default();
        for (cache, id) in [(&first, 1), (&second, 2)] {
            let mut reply = Message::query();
            reply.metadata.id = id;
            reply.add_answer(Record::from_rdata(
                key.name().clone(),
                13,
                RData::A(A::new(100, 66, 77, id as u8)),
            ));
            let (_, hit) = cache.exchange(&key, || async { Ok(reply) }).await.unwrap();
            assert!(!hit);
        }
        let unexpected = || async { panic!("unexpected duplicate request") };
        for (cache, id) in [(&first, 1), (&second, 2)] {
            let (reply, hit) = cache.exchange(&key, unexpected).await.unwrap();
            assert!(hit);
            assert_eq!(reply.metadata.id, id);
        }
        {
            let mut state = first.0.lock().unwrap();
            let Entries::Lru(cache) = &mut state.entries else {
                panic!("expected the default LRU cache")
            };
            assert_eq!(cache.cap().get(), 4096);
            cache.get_mut(&key).unwrap().expires = Instant::now();
        }
        let (release, wait) = oneshot::channel();
        let (stale, hit) = first
            .exchange(&key, || async {
                wait.await.unwrap();
                Ok(Message::query())
            })
            .await
            .unwrap();
        assert!(hit);
        assert_eq!(stale.answers[0].ttl, 1);
        let (again, hit) = first.exchange(&key, unexpected).await.unwrap();
        assert!(hit);
        assert_eq!(again.metadata.id, stale.metadata.id);
        release.send(()).unwrap();
    }

    #[tokio::test]
    async fn clearing_the_cache_starts_a_new_generation_without_stranding_waiters() {
        let cache = Arc::new(WireCache::new(2, CacheAlgorithm::Lru));
        let key = Query::query(Name::from_ascii("shared.test.").unwrap(), RecordType::A);
        let (started, wait_started) = oneshot::channel();
        let (release, wait_release) = oneshot::channel();
        let first = {
            let cache = cache.clone();
            let key = key.clone();
            tokio::spawn(async move {
                cache
                    .exchange(&key, || async move {
                        started.send(()).unwrap();
                        wait_release.await.unwrap();
                        let mut answer = Message::query();
                        answer.metadata.id = 1;
                        Ok(answer)
                    })
                    .await
                    .unwrap()
                    .0
                    .metadata
                    .id
            })
        };
        wait_started.await.unwrap();
        cache.clear();
        let mut answer = Message::query();
        answer.metadata.id = 2;
        let (answer, _) = cache.exchange(&key, || async { Ok(answer) }).await.unwrap();
        assert_eq!(answer.metadata.id, 2);
        release.send(()).unwrap();
        assert_eq!(first.await.unwrap(), 1);
    }

    #[tokio::test]
    async fn a_failed_producer_does_not_leave_a_closed_pending_entry() {
        let cache = Arc::new(WireCache::new(2, CacheAlgorithm::Lru));
        let key = Query::query(Name::from_ascii("failed.test.").unwrap(), RecordType::A);
        assert!(
            cache
                .exchange(&key, || async { panic!("producer unwound") })
                .await
                .is_err()
        );
        assert!(
            cache
                .exchange(&key, || async { Ok(Message::query()) })
                .await
                .is_ok()
        );
    }
}
