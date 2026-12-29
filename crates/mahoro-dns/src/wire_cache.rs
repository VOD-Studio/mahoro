//! Shared upstream DNS responses, including negative answers and stale revalidation.

use std::borrow::Cow;
use std::collections::HashMap;
use std::future::Future;
use std::io;
use std::net::IpAddr;
use std::num::NonZeroUsize;
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use foldhash::fast::RandomState as FastRandomState;
#[cfg(feature = "embed")]
use futures_util::{
    FutureExt,
    future::{BoxFuture, Shared},
};
use hickory_proto::op::{Message, MessageType, Metadata, OpCode, Query, ResponseCode};
use hickory_proto::rr::{DNSClass, Name, RData, Record, RecordType};
use lru::LruCache;
use mahoro_common::arc::ArcCache;
use parking_lot::Mutex;
use tokio::sync::watch;

use crate::resolver::{CacheAlgorithm, DnsError};

// 胜出的上游随答案一起参与合并、过期刷新和淘汰。缓存不持有解析器、凭证或观察者。
#[derive(Debug, Clone)]
pub(crate) struct WireAnswer {
    pub message: Message,
    pub source: AnswerSource,
}

#[derive(Debug, Clone, Copy)]
pub(crate) enum AnswerSource {
    Primary(usize),
    Fallback(usize),
    System(std::net::SocketAddr),
    Dhcp(std::net::SocketAddr),
}

impl WireAnswer {
    pub(crate) fn new(message: Message, index: usize) -> Self {
        Self {
            message,
            source: AnswerSource::Primary(index),
        }
    }
}

impl From<Message> for WireAnswer {
    fn from(message: Message) -> Self {
        Self::new(message, 0)
    }
}

type PendingResult = Result<Arc<WireAnswer>, Arc<DnsError>>;
type PendingSender = watch::Sender<Option<PendingResult>>;

#[derive(Debug)]
struct InFlight {
    result: PendingSender,
    shared: bool,
}

// A process-wide cache can outlive the runtime driving a lookup. Remove the
// exact flight on task cancellation or unwind, before closing its channel.
struct Producer {
    cache: Arc<WireCache>,
    key: Query,
    active: bool,
    result: PendingSender,
}

impl Producer {
    fn publish(&mut self, answer: PendingResult, may_retry: bool) -> bool {
        let next = self
            .cache
            .finish(&self.key, &self.result, &answer, may_retry);
        self.result.send_replace(Some(answer));
        self.active = next.is_some();
        if let Some(result) = next {
            self.result = result;
        }
        self.active
    }

    fn remove(&self, state: &mut State) {
        if state
            .pending
            .get(&self.key)
            .is_some_and(|flight| flight.result.same_channel(&self.result))
        {
            state.pending.remove(&self.key);
        }
    }

    async fn abandoned(&mut self) {
        loop {
            self.result.closed().await;
            // A new waiter can subscribe between the wakeup and the lock.
            let mut state = self.cache.0.lock();
            if self.result.is_closed() {
                self.remove(&mut state);
                self.active = false;
                return;
            }
        }
    }
}

impl Drop for Producer {
    fn drop(&mut self) {
        if self.active {
            self.remove(&mut self.cache.0.lock());
        }
    }
}

/// Extracts an unescaped plain ASCII hostname (without trailing dot) if eligible
/// for the inline UDP fast path.
fn plain_ascii_owner(name: &Name) -> Option<String> {
    let mut out = String::new();
    for label in name.iter() {
        let len = label.len();
        if !(1..=63).contains(&len)
            || label[0] == b'-'
            || label.starts_with(b"xn--")
            || !label
                .iter()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'-' | b'_'))
        {
            return None;
        }
        if !out.is_empty() {
            out.push('.');
        }
        out.push_str(std::str::from_utf8(label).ok()?);
    }
    if out.is_empty() || out.len() > 253 {
        return None;
    }
    Some(out)
}

#[inline]
fn lower_ascii_stack<'a>(domain: &'a str, buf: &'a mut [u8; 256]) -> Cow<'a, str> {
    let bytes = domain.as_bytes();
    if bytes.len() <= buf.len() && bytes.is_ascii() {
        let mut has_upper = false;
        for &b in bytes {
            if b.is_ascii_uppercase() {
                has_upper = true;
                break;
            }
        }
        if !has_upper {
            return Cow::Borrowed(domain);
        }
        for (dst, &src) in buf[..bytes.len()].iter_mut().zip(bytes) {
            *dst = src.to_ascii_lowercase();
        }
        return Cow::Borrowed(
            std::str::from_utf8(&buf[..bytes.len()]).expect("ASCII bytes are valid UTF-8"),
        );
    }
    Cow::Owned(domain.to_ascii_lowercase())
}

/// Plain address RRsets share one exact owner and class. Keep the upstream
/// spelling even though the cache key itself is case insensitive.
#[derive(Debug)]
pub(crate) struct AddressAnswer {
    pub metadata: Metadata,
    pub records: Box<[(IpAddr, u32)]>,
    question: Query,
    owner_exact: Option<Box<str>>,
    source: AnswerSource,
    min_ttl: u32,
}

impl AddressAnswer {
    fn new(query: &Query, answer: &WireAnswer, min_ttl: u32) -> Option<Self> {
        let message = &answer.message;
        let [question] = message.queries.as_slice() else {
            return None;
        };
        if message.message_type != MessageType::Response
            || message.op_code != OpCode::Query
            || message.response_code != ResponseCode::NoError
            || !message.authorities.is_empty()
            || !message.additionals.is_empty()
            || question.query_class() != DNSClass::IN
            || question != query
            || !matches!(question.query_type(), RecordType::A | RecordType::AAAA)
            || !message.answers.iter().all(|record| {
                record.dns_class == DNSClass::IN
                    && record.name.eq_case(question.name())
                    && matches!(
                        (question.query_type(), &record.data),
                        (RecordType::A, RData::A(_)) | (RecordType::AAAA, RData::AAAA(_))
                    )
            })
        {
            return None;
        }
        let records = message
            .answers
            .iter()
            .map(|r| (r.data.ip_addr().expect("validated address record"), r.ttl))
            .collect();
        let owner_exact = plain_ascii_owner(question.name()).map(String::into_boxed_str);
        Some(Self {
            metadata: message.metadata,
            records,
            question: question.clone(),
            owner_exact,
            source: answer.source,
            min_ttl,
        })
    }

    fn expand(&self) -> WireAnswer {
        let mut message = Message::response(self.metadata.id, self.metadata.op_code);
        message.metadata = self.metadata;
        message.queries = vec![self.question.clone()];
        message.answers = self
            .records
            .iter()
            .map(|&(ip, ttl)| Record::from_rdata(self.question.name().clone(), ttl, ip.into()))
            .collect();
        WireAnswer {
            message,
            source: self.source,
        }
    }

    fn expand_for_request(&self, req: &Message, remaining: u32) -> (Message, AnswerSource) {
        let elapsed = self.min_ttl.saturating_sub(remaining);
        let mut message = Message::response(req.metadata.id, self.metadata.op_code);
        message.metadata = self.metadata;
        message.metadata.id = req.metadata.id;
        message.queries.clone_from(&req.queries);
        let mut answers = Vec::with_capacity(self.records.len());
        for &(ip, ttl) in &self.records {
            answers.push(Record::from_rdata(
                self.question.name().clone(),
                ttl.saturating_sub(elapsed).max(1),
                ip.into(),
            ));
        }
        message.answers = answers;
        (message, self.source)
    }
}

#[derive(Debug, Clone)]
enum CachedAnswer {
    Addresses(Arc<AddressAnswer>),
    Full(Arc<WireAnswer>),
}

#[derive(Debug, Clone)]
struct Entry {
    response: CachedAnswer,
    expires: Instant,
}

impl Entry {
    fn new(query: &Query, answer: &Arc<WireAnswer>, round_expiration: bool) -> Option<Self> {
        let response = &answer.message;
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
        // Never cache client-specific OPT data. Compact answers also let the
        // last waiter take the original message without a deep clone.
        let response = if let Some(addresses) = AddressAnswer::new(query, answer, ttl) {
            CachedAnswer::Addresses(Arc::new(addresses))
        } else if response.edns.is_some() {
            let mut copy = (**answer).clone();
            copy.message.edns = None;
            CachedAnswer::Full(Arc::new(copy))
        } else {
            CachedAnswer::Full(Arc::clone(answer))
        };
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

    fn answer(self, now: Instant) -> WireAnswer {
        let mut answer = match self.response {
            CachedAnswer::Addresses(addresses) => addresses.expand(),
            CachedAnswer::Full(response) => Arc::unwrap_or_clone(response),
        };
        let response = &mut answer.message;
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
        answer
    }
}

fn age_section(records: &mut [Record], remaining: u32) {
    let elapsed = records
        .iter()
        .map(|record| record.ttl)
        .min()
        .unwrap_or(0)
        .saturating_sub(remaining);
    for record in records {
        record.ttl = record.ttl.saturating_sub(elapsed).max(1);
    }
}

#[derive(Debug)]
enum Entries {
    Lru(LruCache<Query, Entry, FastRandomState>),
    Arc(Box<ArcCache<Query, Entry>>),
}

impl Entries {
    fn get(&mut self, query: &Query) -> Option<&Entry> {
        match self {
            Self::Lru(cache) => cache.get(query),
            Self::Arc(cache) => cache.get(query),
        }
    }

    fn put(
        &mut self,
        query: Query,
        response: &Arc<WireAnswer>,
        udp_a: &mut HashMap<Box<str>, Query, FastRandomState>,
        udp_aaaa: &mut HashMap<Box<str>, Query, FastRandomState>,
    ) {
        if let Some(entry) = Entry::new(&query, response, matches!(self, Self::Arc(_))) {
            match self {
                Self::Lru(cache) => {
                    let udp_target = match &entry.response {
                        CachedAnswer::Addresses(addr) => addr.owner_exact.as_ref().map(|owner| {
                            (
                                owner.to_ascii_lowercase().into_boxed_str(),
                                addr.question.query_type(),
                            )
                        }),
                        CachedAnswer::Full(_) => None,
                    };
                    if let Some((evicted_key, evicted_entry)) = cache.push(query.clone(), entry)
                        && let CachedAnswer::Addresses(addr) = &evicted_entry.response
                        && let Some(owner) = &addr.owner_exact
                    {
                        let lower = owner.to_ascii_lowercase();
                        match evicted_key.query_type() {
                            RecordType::A => {
                                udp_a.remove(lower.as_str());
                            }
                            RecordType::AAAA => {
                                udp_aaaa.remove(lower.as_str());
                            }
                            _ => {}
                        }
                    }
                    match udp_target {
                        Some((lower, RecordType::A)) => {
                            udp_a.insert(lower, query);
                        }
                        Some((lower, RecordType::AAAA)) => {
                            udp_aaaa.insert(lower, query);
                        }
                        _ => {
                            if query.query_class() == DNSClass::IN
                                && matches!(query.query_type(), RecordType::A | RecordType::AAAA)
                                && let Some(owner) = plain_ascii_owner(query.name())
                            {
                                let lower = owner.to_ascii_lowercase();
                                match query.query_type() {
                                    RecordType::A => {
                                        udp_a.remove(lower.as_str());
                                    }
                                    RecordType::AAAA => {
                                        udp_aaaa.remove(lower.as_str());
                                    }
                                    _ => {}
                                }
                            }
                        }
                    }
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
    udp_a: HashMap<Box<str>, Query, FastRandomState>,
    udp_aaaa: HashMap<Box<str>, Query, FastRandomState>,
    configured_capacity: NonZeroUsize,
    effective_capacity: NonZeroUsize,
    pause_background: bool,
    pending: HashMap<Query, InFlight, FastRandomState>,
    #[cfg(feature = "embed")]
    forwarding: HashMap<Query, std::sync::Weak<ForwardingFlight>, FastRandomState>,
}

#[cfg(feature = "embed")]
enum ScopedQuery<F> {
    Isolated(std::pin::Pin<Box<F>>),
    Forwarding(Arc<ForwardingFlight>),
}

// 只由业务等待者持有。最后一个等待者退出时同步释放未完成的上游请求；
// 普通 singleflight 的后台重试、过期刷新与该生命周期无关。
#[cfg(feature = "embed")]
#[derive(Debug)]
struct ForwardingFlight {
    cache: Arc<WireCache>,
    key: Query,
    result: Shared<BoxFuture<'static, PendingResult>>,
}

#[cfg(feature = "embed")]
impl Drop for ForwardingFlight {
    fn drop(&mut self) {
        let mut state = self.cache.0.lock();
        if state
            .forwarding
            .get(&self.key)
            .is_some_and(|current| std::ptr::eq(current.as_ptr(), self))
            && let Some((key, _)) = state.forwarding.remove_entry(&self.key)
            && let Some(Ok(answer)) = self.result.peek()
        {
            let State {
                entries,
                udp_a,
                udp_aaaa,
                ..
            } = &mut *state;
            entries.put(key, answer, udp_a, udp_aaaa);
        }
    }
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
            configured_capacity: capacity,
            effective_capacity: capacity,
            pause_background: false,
            entries: match algorithm {
                CacheAlgorithm::Lru => {
                    Entries::Lru(LruCache::with_hasher(capacity, FastRandomState::default()))
                }
                CacheAlgorithm::Arc => Entries::Arc(Box::new(ArcCache::new(capacity))),
            },
            udp_a: HashMap::with_hasher(FastRandomState::default()),
            udp_aaaa: HashMap::with_hasher(FastRandomState::default()),
            pending: HashMap::with_hasher(FastRandomState::default()),
            #[cfg(feature = "embed")]
            forwarding: HashMap::with_hasher(FastRandomState::default()),
        }))
    }

    pub(crate) fn budget(&self) -> usize {
        self.0.lock().effective_capacity.get()
    }

    /// Retire stale responses and enforce a fraction of the configured size
    /// without invalidating singleflight channels or changing cache policy.
    pub(crate) fn trim(&self, divisor: NonZeroUsize, pause_background: bool) -> (usize, usize) {
        let mut state = self.0.lock();
        let capacity = NonZeroUsize::new(state.configured_capacity.get().div_ceil(divisor.get()))
            .expect("nonempty DNS cache");
        state.pause_background = pause_background;
        state.effective_capacity = capacity;
        let now = Instant::now();
        let State {
            entries,
            udp_a,
            udp_aaaa,
            ..
        } = &mut *state;
        let removed = match entries {
            Entries::Lru(cache) => {
                let before = cache.len();
                cache.retain(|_, entry| now < entry.expires);
                cache.resize(capacity);
                udp_a.retain(|_, key| cache.contains(key));
                udp_aaaa.retain(|_, key| cache.contains(key));
                before - cache.len()
            }
            Entries::Arc(cache) => cache.trim(capacity, |entry| now < entry.expires),
        };
        (capacity.get(), removed)
    }

    pub(crate) fn clear(&self) {
        let mut state = self.0.lock();
        state.entries.clear();
        state.udp_a.clear();
        state.udp_aaaa.clear();
        state.pending.clear();
        #[cfg(feature = "embed")]
        state.forwarding.clear();
    }

    pub(crate) fn reset_pending(&self) {
        let mut state = self.0.lock();
        state.pending.clear();
        #[cfg(feature = "embed")]
        state.forwarding.clear();
    }

    /// Zero-allocation UDP cache probe for plain ASCII IN A/AAAA queries.
    pub(crate) fn try_udp_hit_ascii(
        &self,
        domain: &str,
        qtype: RecordType,
        capacity: usize,
    ) -> Option<(Arc<AddressAnswer>, u32)> {
        let mut buf = [0u8; 256];
        let lower = lower_ascii_stack(domain, &mut buf);
        let mut state = self.0.try_lock()?;
        let State {
            entries,
            udp_a,
            udp_aaaa,
            ..
        } = &mut *state;
        let Entries::Lru(cache) = entries else {
            return None;
        };
        let query = match qtype {
            RecordType::A => udp_a.get(lower.as_ref())?,
            RecordType::AAAA => udp_aaaa.get(lower.as_ref())?,
            _ => return None,
        };
        let hot = cache.peek_mru().filter(|(key, _)| *key == query);
        let entry = match hot {
            Some((_, entry)) => entry,
            None => cache.peek(query)?,
        };
        let CachedAnswer::Addresses(addresses) = &entry.response else {
            return None;
        };
        let now = Instant::now();
        if now >= entry.expires
            || addresses.records.len() > capacity
            || addresses.owner_exact.as_deref() != Some(domain)
        {
            return None;
        }
        let remaining = (entry.expires - now).as_secs() as u32;
        let elapsed = addresses.min_ttl.saturating_sub(remaining);
        let answer = Arc::clone(addresses);
        if hot.is_none() {
            cache.promote(query);
        }
        Some((answer, elapsed))
    }

    /// Synchronous fresh-cache probe for `DnsResolver::exchange`, avoiding `Entry`
    /// cloning and double-cloning `req.queries`.
    pub(crate) fn try_exchange_hit(&self, req: &Message) -> Option<(Message, AnswerSource)> {
        let query = req.queries.first()?;
        let mut state = self.0.lock();
        let now = Instant::now();
        let entry = state.entries.get(query)?;
        if now >= entry.expires {
            return None;
        }
        match &entry.response {
            CachedAnswer::Addresses(addresses) => {
                let remaining = (entry.expires - now).as_secs() as u32;
                let addresses = Arc::clone(addresses);
                drop(state);
                Some(addresses.expand_for_request(req, remaining))
            }
            CachedAnswer::Full(_) => {
                let entry = entry.clone();
                drop(state);
                let mut answer = entry.answer(now);
                answer.message.metadata.id = req.metadata.id;
                answer.message.queries.clone_from(&req.queries);
                Some((answer.message, answer.source))
            }
        }
    }

    /// Probe without waiting behind a cache fill or promoting a deferred
    /// request twice. ARC history lookups can evict entries even on a miss,
    /// so leave those and all stale refreshes to the normal exchange.
    #[cfg(test)]
    pub(crate) fn try_udp_hit(
        &self,
        query: &Query,
        capacity: usize,
    ) -> Option<(Arc<AddressAnswer>, u32)> {
        let mut state = self.0.try_lock()?;
        let Entries::Lru(cache) = &mut state.entries else {
            return None;
        };
        let hot = cache.peek_mru().filter(|(key, _)| *key == query);
        let entry = match hot {
            Some((_, entry)) => entry,
            None => cache.peek(query)?,
        };
        let CachedAnswer::Addresses(addresses) = &entry.response else {
            return None;
        };
        let now = Instant::now();
        if now >= entry.expires
            || addresses.records.len() > capacity
            || !addresses.question.name().eq_case(query.name())
        {
            return None;
        }
        let remaining = (entry.expires - now).as_secs() as u32;
        let elapsed = addresses.min_ttl.saturating_sub(remaining);
        let answer = Arc::clone(addresses);
        if hot.is_none() {
            cache.promote(query);
        }
        Some((answer, elapsed))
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
        self.exchange_inner(query, false, || (fetch(), None::<fn() -> F>))
            .await
            .map(|(answer, cached)| (answer.message, cached))
    }

    /// A single failed request gets one background retry in the reference
    /// resolver. Coalesced callers all see the original result without a retry.
    /// Build the reusable request only on a miss or a stale refresh.
    pub async fn exchange_retrying<F, R>(
        self: &Arc<Self>,
        query: &Query,
        prepare: impl FnOnce() -> R,
    ) -> Result<(Message, bool), DnsError>
    where
        F: Future<Output = Result<Message, DnsError>> + Send + 'static,
        R: Fn() -> F + Send + 'static,
    {
        self.exchange_answer(query, false, prepare)
            .await
            .map(|(answer, cached)| (answer.message, cached))
    }

    pub(crate) async fn exchange_answer<F, R, T>(
        self: &Arc<Self>,
        query: &Query,
        speculative: bool,
        prepare: impl FnOnce() -> R,
    ) -> Result<(WireAnswer, bool), DnsError>
    where
        F: Future<Output = Result<T, DnsError>> + Send + 'static,
        R: Fn() -> F + Send + 'static,
        T: Into<WireAnswer>,
    {
        self.exchange_inner(query, speculative, || {
            let fetch = prepare();
            (fetch(), Some(fetch))
        })
        .await
    }

    async fn exchange_inner<F, R, T>(
        self: &Arc<Self>,
        query: &Query,
        speculative: bool,
        prepare: impl FnOnce() -> (F, Option<R>),
    ) -> Result<(WireAnswer, bool), DnsError>
    where
        F: Future<Output = Result<T, DnsError>> + Send + 'static,
        R: FnOnce() -> F + Send + 'static,
        T: Into<WireAnswer>,
    {
        #[cfg(feature = "embed")]
        if crate::resolver::scoped_request() {
            let request = {
                let mut state = self.0.lock();
                let now = Instant::now();
                if let Some(entry) = state.entries.get(query)
                    && now < entry.expires
                {
                    let entry = entry.clone();
                    drop(state);
                    return Ok((entry.answer(now), true));
                }
                if crate::resolver::request::isolated() {
                    ScopedQuery::Isolated(Box::pin(prepare().0))
                } else if let Some(active) = state
                    .forwarding
                    .get(query)
                    .and_then(std::sync::Weak::upgrade)
                {
                    ScopedQuery::Forwarding(active)
                } else {
                    let (upstream, _) = prepare();
                    let result = async move {
                        upstream
                            .await
                            .map(|value| Arc::new(value.into()))
                            .map_err(Arc::new)
                    }
                    .boxed()
                    .shared();
                    let flight = Arc::new(ForwardingFlight {
                        cache: self.clone(),
                        key: query.clone(),
                        result,
                    });
                    state
                        .forwarding
                        .insert(query.clone(), Arc::downgrade(&flight));
                    ScopedQuery::Forwarding(flight)
                }
            };
            return match request {
                ScopedQuery::Isolated(upstream) => {
                    upstream.await.map(|answer| (answer.into(), false))
                }
                ScopedQuery::Forwarding(flight) => flight
                    .result
                    .clone()
                    .await
                    .map(|answer| ((*answer).clone(), false))
                    .map_err(DnsError::Shared),
            };
        }
        let (stale, mut pending) = {
            let mut state = self.0.lock();
            // Under critical pressure a stale hit becomes a normal foreground
            // miss. Do not serve stale answers forever with refresh disabled.
            let pause_background = state.pause_background;
            let now = Instant::now();
            let stale = match state.entries.get(query).cloned() {
                Some(entry) if now < entry.expires => {
                    drop(state);
                    return Ok((entry.answer(now), true));
                }
                Some(entry) if !pause_background => Some((entry, now)),
                _ => None,
            };
            // Only real waiters hold receivers. A late AAAA producer cannot
            // outlive its last waiter, or admit a new one after cancellation.
            let pending = if let Some(flight) = state.pending.get_mut(query) {
                flight.shared = true;
                flight.result.subscribe()
            } else {
                let (result, pending) = watch::channel(None);
                let (upstream, retry) = prepare();
                let cancel_on_idle = speculative && stale.is_none();
                let mut producer = Producer {
                    cache: self.clone(),
                    key: query.clone(),
                    active: true,
                    result: result.clone(),
                };
                state.pending.insert(
                    query.clone(),
                    InFlight {
                        result,
                        shared: false,
                    },
                );
                // A shutting-down runtime can drop the task inside spawn.
                drop(state);
                tokio::spawn(async move {
                    let answer = tokio::select! {
                        biased;
                        _ = producer.abandoned(), if cancel_on_idle => return,
                        answer = upstream => answer,
                    }
                    .map(|value| Arc::new(value.into()))
                    .map_err(Arc::new);
                    if producer.publish(answer, retry.is_some())
                        && let Some(fetch) = retry
                    {
                        let answer = fetch()
                            .await
                            .map(|value| Arc::new(value.into()))
                            .map_err(Arc::new);
                        producer.publish(answer, false);
                    }
                });
                pending
            };
            (stale, pending)
        };
        if let Some((entry, now)) = stale {
            return Ok((entry.answer(now), true));
        }
        let response = pending
            .wait_for(Option::is_some)
            .await
            .map_err(io::Error::other)?
            .as_ref()
            .expect("DNS query finished")
            .clone();
        // The last waiter can take the original if the cache didn't retain it.
        drop(pending);
        response
            .map(|answer| (Arc::unwrap_or_clone(answer), false))
            .map_err(DnsError::Shared)
    }

    fn finish(
        &self,
        key: &Query,
        request: &PendingSender,
        answer: &PendingResult,
        may_retry: bool,
    ) -> Option<PendingSender> {
        let mut state = self.0.lock();
        let may_retry = may_retry && !state.pause_background;
        let pending = state.pending.get_mut(key)?;
        if !pending.result.same_channel(request) {
            return None;
        }
        if may_retry && answer.is_err() && !pending.shared {
            // Publish the new singleflight channel before waking the first
            // caller. Any subsequent miss can then join the retry.
            let (sender, _) = watch::channel(None);
            pending.result = sender.clone();
            return Some(sender);
        }
        let (key, _) = state.pending.remove_entry(key)?;
        if let Ok(answer) = answer {
            let State {
                entries,
                udp_a,
                udp_aaaa,
                ..
            } = &mut *state;
            entries.put(key, answer, udp_a, udp_aaaa);
        }
        None
    }
}

#[cfg(test)]
mod tests {
    use hickory_proto::rr::Name;
    use tokio::sync::oneshot;

    use super::*;

    #[tokio::test]
    async fn pressure_drops_expired_answers_before_shrinking_and_preserves_waiters() {
        let cache = Arc::new(WireCache::new(2, CacheAlgorithm::Lru));
        let hot = Query::query(Name::from_ascii("hot.test.").unwrap(), RecordType::A);
        let cold = Query::query(Name::from_ascii("cold.test.").unwrap(), RecordType::A);
        let fetch = || async {
            let mut answer = Message::query();
            answer.metadata.response_code = ResponseCode::ServFail;
            Ok(answer)
        };
        cache.exchange(&hot, fetch).await.unwrap();
        cache.exchange(&cold, fetch).await.unwrap();
        {
            let mut state = cache.0.lock();
            let Entries::Lru(entries) = &mut state.entries else {
                unreachable!()
            };
            entries.get_mut(&cold).unwrap().expires = Instant::now();
        }
        let (release, wait) = oneshot::channel();
        let stale = cache
            .exchange(&cold, || async move {
                wait.await.unwrap();
                Ok(Message::query())
            })
            .await
            .unwrap();
        assert!(stale.1);
        assert_eq!(cache.trim(NonZeroUsize::new(2).unwrap(), true), (1, 1));
        assert!(cache.exchange(&hot, fetch).await.unwrap().1);
        let mut waiter = std::pin::pin!(cache.exchange(&cold, || async {
            panic!("a pending refresh must still be shared")
        }));
        tokio::select! {
            biased;
            _ = &mut waiter => panic!("joined request completed before the refresh"),
            _ = std::future::ready(()) => {}
        }
        release.send(()).unwrap();
        assert!(!waiter.await.unwrap().1);
    }

    #[tokio::test]
    async fn pressure_keeps_hot_answers_and_restores_the_configured_capacity() {
        for algorithm in [CacheAlgorithm::Lru, CacheAlgorithm::Arc] {
            let cache = Arc::new(WireCache::new(4, algorithm));
            let key = |n| {
                Query::query(
                    Name::from_ascii(format!("{n}.test.")).unwrap(),
                    RecordType::A,
                )
            };
            let fetch = || async {
                let mut answer = Message::query();
                answer.metadata.response_code = ResponseCode::ServFail;
                Ok(answer)
            };
            for n in 0..4 {
                cache.exchange(&key(n), fetch).await.unwrap();
            }
            assert!(cache.exchange(&key(0), fetch).await.unwrap().1);
            assert_eq!(cache.trim(NonZeroUsize::new(4).unwrap(), true), (1, 3));
            assert!(cache.exchange(&key(0), fetch).await.unwrap().1);
            assert!(!cache.exchange(&key(3), fetch).await.unwrap().1);
            assert_eq!(cache.trim(NonZeroUsize::MIN, false), (4, 0));
            for n in 0..4 {
                cache.exchange(&key(n), fetch).await.unwrap();
            }
            assert!(cache.exchange(&key(0), fetch).await.unwrap().1);
        }
    }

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
            let mut state = first.0.lock();
            let Entries::Lru(cache) = &mut state.entries else {
                panic!("expected the default LRU cache")
            };
            assert_eq!(cache.cap().get(), 4096);
            cache.get_mut(&key).unwrap().expires = Instant::now();
        }
        assert!(first.try_udp_hit(&key, 1).is_none());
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

    #[test]
    fn cached_addresses_keep_mapped_ipv6_owner_flags_and_upstream_on_stale_hits() {
        use hickory_proto::serialize::binary::BinEncodable;

        let key = Query::query(Name::from_ascii("v6.example.").unwrap(), RecordType::AAAA);
        let owner = Name::from_ascii("V6.Example.").unwrap();
        let mut message = Message::response(42, OpCode::Query);
        message.metadata.authentic_data = true;
        message.add_query(Query::query(owner.clone(), RecordType::AAAA));
        for (ip, ttl) in [("::ffff:192.0.2.1", 120), ("2001:db8::1", 155)] {
            let ip: IpAddr = ip.parse().unwrap();
            message.add_answer(Record::from_rdata(owner.clone(), ttl, ip.into()));
        }
        let answer = Arc::new(WireAnswer {
            message,
            source: AnswerSource::Fallback(3),
        });
        let entry = Entry::new(&key, &answer, false).unwrap();
        let expires = entry.expires;
        let stale = entry.answer(expires);
        assert!(matches!(stale.source, AnswerSource::Fallback(3)));
        let mut expected = answer.message.clone();
        for record in &mut expected.answers {
            record.ttl = 1;
        }
        assert_eq!(
            stale.message.to_bytes().unwrap(),
            expected.to_bytes().unwrap()
        );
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
    async fn a_failed_single_caller_returns_before_the_background_answer_is_cached() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        use tokio::sync::Notify;

        let cache = Arc::new(WireCache::default());
        let key = Query::query(Name::from_ascii("retry.test.").unwrap(), RecordType::A);
        let count = Arc::new(AtomicUsize::new(0));
        let release = Arc::new(Notify::new());
        let failed = cache.exchange_retrying(&key, || {
            let count = count.clone();
            let release = release.clone();
            move || {
                let call = count.fetch_add(1, Ordering::Relaxed);
                let release = release.clone();
                async move {
                    if call == 0 {
                        return Err(DnsError::UpstreamFailure("SERVFAIL"));
                    }
                    release.notified().await;
                    let mut answer = Message::query();
                    answer.metadata.id = 73;
                    Ok(answer)
                }
            }
        });
        assert!(failed.await.is_err());
        release.notify_one();
        let (response, hit) = cache
            .exchange(&key, || async {
                panic!("a subsequent query should join the background retry")
            })
            .await
            .unwrap();
        assert!(!hit);
        assert_eq!(response.metadata.id, 73);
        assert_eq!(count.load(Ordering::Relaxed), 2);
    }

    #[tokio::test]
    async fn concurrent_waiters_share_a_single_failure_without_retries() {
        use std::sync::atomic::{AtomicUsize, Ordering};

        let cache = Arc::new(WireCache::default());
        let key = Query::query(Name::from_ascii("shared.test.").unwrap(), RecordType::A);
        let count = Arc::new(AtomicUsize::new(0));
        let first = cache.exchange_retrying(&key, || {
            let count = count.clone();
            move || {
                count.fetch_add(1, Ordering::Relaxed);
                async { Err(DnsError::UpstreamFailure("SERVFAIL")) }
            }
        });
        let other = cache.exchange(&key, || async {
            panic!("the second client should coalesce with the first")
        });
        let (first, other) = tokio::join!(biased; first, other);
        assert!(first.is_err() && other.is_err());
        assert_eq!(count.load(Ordering::Relaxed), 1);
        assert!(cache.0.lock().pending.is_empty());
    }

    #[test]
    fn runtime_shutdown_releases_abandoned_flights_without_another_lookup() {
        let cache = Arc::new(WireCache::new(2, CacheAlgorithm::Lru));
        let runtime = tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap();
        runtime.block_on(async {
            for n in 0..8 {
                let key = Query::query(
                    Name::from_ascii(format!("{n}.test.")).unwrap(),
                    RecordType::A,
                );
                tokio::select! {
                    biased;
                    _ = cache.exchange(&key, std::future::pending) => panic!("unexpected response"),
                    _ = std::future::ready(()) => {}
                }
            }
        });
        assert_eq!(cache.0.lock().pending.len(), 8);
        drop(runtime);
        assert!(cache.0.lock().pending.is_empty());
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
        assert!(cache.0.lock().pending.is_empty());
        assert!(
            cache
                .exchange(&key, || async { Ok(Message::query()) })
                .await
                .is_ok()
        );
    }

    #[tokio::test]
    async fn resetting_pending_forgets_inflight_lookups_while_preserving_cached_entries() {
        use hickory_proto::rr::{RData, rdata::A};

        let cache = Arc::new(WireCache::new(4, CacheAlgorithm::Lru));
        let cached_key = Query::query(Name::from_ascii("cached.test.").unwrap(), RecordType::A);
        let mut cached_reply = Message::query();
        cached_reply.metadata.id = 42;
        cached_reply.add_answer(Record::from_rdata(
            cached_key.name().clone(),
            60,
            RData::A(A::new(1, 2, 3, 4)),
        ));
        let (_, hit) = cache
            .exchange(&cached_key, || async { Ok(cached_reply) })
            .await
            .unwrap();
        assert!(!hit);

        let inflight_key = Query::query(Name::from_ascii("inflight.test.").unwrap(), RecordType::A);
        let (started, wait_started) = oneshot::channel();
        let (release, wait_release) = oneshot::channel();
        let old_lookup = {
            let cache = cache.clone();
            let key = inflight_key.clone();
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

        cache.reset_pending();

        // Cached entry stays warm after resetting pending lookups.
        let (cached_again, hit) = cache
            .exchange(&cached_key, || async {
                panic!("cached answer should remain after reset_pending")
            })
            .await
            .unwrap();
        assert!(hit);
        assert_eq!(cached_again.metadata.id, 42);

        // New caller starts a fresh upstream lookup instead of joining the forgotten one.
        let mut fresh_reply = Message::query();
        fresh_reply.metadata.id = 2;
        let (fresh, hit) = cache
            .exchange(&inflight_key, || async { Ok(fresh_reply) })
            .await
            .unwrap();
        assert!(!hit);
        assert_eq!(fresh.metadata.id, 2);

        // Original caller still wakes cleanly when its old upstream finishes.
        release.send(()).unwrap();
        assert_eq!(old_lookup.await.unwrap(), 1);
    }
}
