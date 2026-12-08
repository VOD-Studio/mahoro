//! Shared upstream DNS responses, including negative answers and stale revalidation.

use std::collections::HashMap;
use std::future::Future;
use std::io;
use std::num::NonZeroUsize;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use hickory_proto::op::{Message, Query, ResponseCode};
use hickory_proto::rr::{Record, RecordType};
use lru::LruCache;
use tokio::sync::watch;

use crate::resolver::DnsError;

type PendingResult = Result<Arc<Message>, Arc<DnsError>>;
type PendingQuery = watch::Receiver<Option<PendingResult>>;

#[derive(Debug)]
struct Entry {
    response: Message,
    expires: Instant,
}

impl Entry {
    fn new(query: &Query, response: &Message) -> Option<Self> {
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
        Some(Self {
            response,
            expires: Instant::now() + Duration::from_secs(u64::from(ttl)),
        })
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
struct State {
    entries: LruCache<Query, Entry>,
    pending: HashMap<Query, PendingQuery>,
}

#[derive(Debug)]
pub(crate) struct WireCache(Mutex<State>);

impl WireCache {
    pub(crate) fn new(capacity: usize) -> Self {
        let capacity = NonZeroUsize::new(capacity).unwrap_or(NonZeroUsize::new(4096).unwrap());
        Self(Mutex::new(State {
            entries: LruCache::new(capacity),
            pending: HashMap::new(),
        }))
    }

    pub(crate) fn clear(&self) {
        let mut state = self.0.lock().expect("DNS cache lock");
        state.entries.clear();
        state.pending.clear();
    }

    pub(crate) async fn exchange<F>(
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
            if let Ok(answer) = answer
                && let Some(entry) = Entry::new(&key, answer)
            {
                state.entries.put(key, entry);
            }
        }
    }
}
