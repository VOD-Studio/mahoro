use std::borrow::Cow;
use std::hash::{BuildHasher, RandomState};
use std::net::IpAddr;
use std::num::NonZeroUsize;
use std::sync::{Arc, LazyLock, Mutex};

use mahoro_common::lru::ExpiringLru;
use mahoro_common::metadata::Metadata;
use publicsuffix::{List, Psl};
use time::Timestamp;

use crate::adapter::ProxyAdapter;

// INFALLIBLE: the cache capacity is a positive constant.
const STICKY_CAPACITY: NonZeroUsize = NonZeroUsize::new(1000).expect("positive capacity");
const STICKY_TTL_SECONDS: i64 = 600;
const CONSISTENT_ATTEMPTS: u64 = 5;
const STICKY_ATTEMPTS: usize = 4;

static HASHER: LazyLock<RandomState> = LazyLock::new(RandomState::new);
static SUFFIXES: LazyLock<List> = LazyLock::new(|| {
    // INFALLIBLE: the compiled-in PSL is a validated, fixed reference snapshot.
    List::from_bytes(include_bytes!("public_suffix_list.dat")).expect("embedded public suffix list")
});

/// Load-balancing strategy (`load-balance.strategy`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum BalanceStrategy {
    #[default]
    ConsistentHashing,
    RoundRobin,
    StickySessions,
}

impl BalanceStrategy {
    pub fn parse(value: &str) -> Result<Self, String> {
        match value {
            "" | "consistent-hashing" => Ok(Self::ConsistentHashing),
            "round-robin" => Ok(Self::RoundRobin),
            "sticky-sessions" => Ok(Self::StickySessions),
            _ => Err(format!("unsupported strategy: {value}")),
        }
    }
}

pub(super) struct Balance {
    state: StrategyState,
    use_inbound_user: bool,
}

enum StrategyState {
    Consistent,
    RoundRobin(Mutex<usize>),
    Sticky(Mutex<ExpiringLru<u64, usize>>),
}

impl Balance {
    pub(super) fn new(strategy: BalanceStrategy, use_inbound_user: bool) -> Self {
        let state =
            match strategy {
                BalanceStrategy::ConsistentHashing => StrategyState::Consistent,
                BalanceStrategy::RoundRobin => StrategyState::RoundRobin(Mutex::default()),
                BalanceStrategy::StickySessions => StrategyState::Sticky(Mutex::new(
                    ExpiringLru::new(Some(STICKY_CAPACITY), STICKY_TTL_SECONDS, false),
                )),
            };
        Self {
            state,
            use_inbound_user,
        }
    }

    #[cfg(test)]
    fn from_config(strategy: &str, hash_key: &str) -> Result<Self, String> {
        let (strategy, user) = Self::parameters(strategy, hash_key)?;
        Ok(Self::new(strategy, user))
    }

    pub(super) fn parameters(
        strategy: &str,
        hash_key: &str,
    ) -> Result<(BalanceStrategy, bool), String> {
        let use_inbound_user = match hash_key {
            "" => false,
            "in-user" => true,
            _ => return Err(format!("unsupported hash-key: {hash_key}")),
        };
        let strategy = BalanceStrategy::parse(strategy)?;
        if strategy == BalanceStrategy::RoundRobin && use_inbound_user {
            return Err("unsupported hash-key: round-robin does not hash".to_owned());
        }
        Ok((strategy, use_inbound_user))
    }

    pub(super) fn pick(
        &self,
        members: &[Arc<dyn ProxyAdapter>],
        metadata: &Metadata,
        url: &str,
        touch: bool,
    ) -> usize {
        let count = members.len();
        let alive = |index: usize| members[index].alive_for_url(url);
        match &self.state {
            StrategyState::RoundRobin(cursor) => {
                let mut cursor = cursor
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                if let Some(index) = (0..count)
                    .map(|offset| (*cursor + offset) % count)
                    .find(|&index| alive(index))
                {
                    if touch {
                        *cursor = (index + 1) % count;
                    }
                    return index;
                }
                if touch {
                    *cursor %= count;
                }
                0
            }
            StrategyState::Consistent => {
                let key = self.hash(metadata, false);
                (0..CONSISTENT_ATTEMPTS)
                    .map(|offset| jump_hash(key.wrapping_add(offset), count))
                    .chain(0..count)
                    .find(|&index| alive(index))
                    .unwrap_or(0)
            }
            StrategyState::Sticky(cache) => {
                let key = self.hash(metadata, true);
                let mut cache = cache
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                if super::is_preview() {
                    return cache
                        .peek(&key)
                        .copied()
                        .filter(|&index| index < count && alive(index))
                        .unwrap_or_else(|| {
                            mahoro_common::notes::mark("selection", "sticky-cold");
                            (0..count).find(|&index| alive(index)).unwrap_or(0)
                        });
                }
                let cached = cache.get(&key).copied().filter(|&index| index < count);
                let candidate = || {
                    let nanos =
                        i64::try_from(Timestamp::now().as_nanoseconds()).unwrap_or_default();
                    jump_hash(key.wrapping_add(nanos as u64), count)
                };
                let first = cached.unwrap_or_else(candidate);
                let selected = std::iter::once(first)
                    .chain(std::iter::repeat_with(candidate))
                    .take(STICKY_ATTEMPTS)
                    .find(|&index| alive(index));
                if cached.is_none() || selected != cached {
                    cache.insert(key, selected.unwrap_or(0));
                }
                selected.unwrap_or(0)
            }
        }
    }

    fn hash(&self, metadata: &Metadata, include_source: bool) -> u64 {
        if self.use_inbound_user && !metadata.in_user.is_empty() {
            return HASHER.hash_one(metadata.in_user.as_str());
        }
        let destination = destination_key(metadata);
        if include_source {
            let source = metadata
                .src_ip
                .map_or_else(|| "invalid IP".to_owned(), |ip| ip.to_string());
            HASHER.hash_one(source + destination.as_ref())
        } else {
            HASHER.hash_one(destination.as_ref())
        }
    }
}

pub(super) fn destination_key(metadata: &Metadata) -> Cow<'_, str> {
    let host = &metadata.host;
    if host.parse::<IpAddr>().is_ok() {
        return Cow::Borrowed(host);
    }
    if !host.is_empty()
        && !host.starts_with('.')
        && !host.ends_with('.')
        && !host.contains("..")
        && let Some(domain) = SUFFIXES.domain(host.as_bytes())
    {
        // The PSL returns a slice of an already valid UTF-8 hostname.
        let start = host.len() - domain.as_bytes().len();
        return Cow::Borrowed(&host[start..]);
    }
    metadata
        .dst_ip
        .map_or_else(|| Cow::Borrowed(""), |ip| Cow::Owned(ip.to_string()))
}

fn jump_hash(mut key: u64, buckets: usize) -> usize {
    let mut bucket = 0;
    let mut next = 0;
    while next < buckets {
        bucket = next;
        key = key.wrapping_mul(2_862_933_555_777_941_757).wrapping_add(1);
        next = ((bucket + 1) as f64 * ((1u64 << 31) as f64 / ((key >> 33) + 1) as f64)) as usize;
    }
    bucket
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::outbound::DirectAdapter;

    #[test]
    fn keys_follow_reference_public_suffix_and_address_rules() {
        let mut metadata = Metadata {
            src_ip: Some("192.0.2.1".parse().unwrap()),
            dst_ip: Some("198.51.100.7".parse().unwrap()),
            ..Metadata::default()
        };
        for (host, key) in [
            ("one.team.example.co.uk", "example.co.uk"),
            ("one.team.github.io", "team.github.io"),
            ("sub.foo.bar.ck", "foo.bar.ck"),
            ("sub.www.ck", "www.ck"),
            ("leaf.tenant.unknown", "tenant.unknown"),
            ("leaf.a.xn--55qx5d.cn", "a.xn--55qx5d.cn"),
            ("leaf.a.公司.cn", "公司.cn"),
            ("leaf.a.CO.UK", "CO.UK"),
            ("127.0.0.1", "127.0.0.1"),
            ("2001:0db8::7", "2001:0db8::7"),
            ("co.uk", "198.51.100.7"),
            ("", "198.51.100.7"),
            ("localhost", "198.51.100.7"),
            (".example.com", "198.51.100.7"),
            ("example.com.", "198.51.100.7"),
            ("sub..example.com", "198.51.100.7"),
        ] {
            metadata.host = host.to_owned();
            assert_eq!(destination_key(&metadata), key, "{host}");
        }

        let balance = Balance::from_config("sticky-sessions", "in-user").unwrap();
        let fallback = Balance::from_config("sticky-sessions", "").unwrap();
        metadata.host = "a.example.com".to_owned();
        assert_eq!(
            balance.hash(&metadata, true),
            fallback.hash(&metadata, true)
        );
        metadata.in_user = "alice".to_owned();
        let user = balance.hash(&metadata, true);
        metadata.src_ip = Some("192.0.2.2".parse().unwrap());
        metadata.host = "b.example.org".to_owned();
        assert_eq!(balance.hash(&metadata, true), user);
        assert_eq!(balance.hash(&metadata, false), user);
    }

    #[tokio::test]
    async fn sticky_sessions_keep_the_replacement_when_members_grow_back() {
        let balance = Balance::new(BalanceStrategy::StickySessions, false);
        let StrategyState::Sticky(cache) = &balance.state else {
            unreachable!()
        };
        let members: [Arc<dyn ProxyAdapter>; 3] = [
            Arc::new(DirectAdapter::new()),
            Arc::new(DirectAdapter::new()),
            Arc::new(DirectAdapter::new()),
        ];
        let metadata = Metadata::default();
        let key = balance.hash(&metadata, true);
        cache.lock().unwrap().insert(key, 2);

        // Inspecting the smaller group must not change the original affinity.
        let preview =
            crate::group::preview(async { balance.pick(&members[..2], &metadata, "", false) });
        assert_eq!(preview.await, 0);
        assert_eq!(balance.pick(&members, &metadata, "", true), 2);

        // Both remaining members are healthy, so the first candidate always wins.
        let selected = balance.pick(&members[..2], &metadata, "", true);
        assert!(selected < 2);
        assert_eq!(balance.pick(&members, &metadata, "", true), selected);
    }

    #[test]
    fn sticky_sessions_expire_without_extending_on_read_and_evict_least_recent() {
        let balance = Balance::new(BalanceStrategy::StickySessions, false);
        let StrategyState::Sticky(cache) = &balance.state else {
            unreachable!()
        };
        let members: Vec<Arc<dyn ProxyAdapter>> = vec![
            Arc::new(DirectAdapter::new()),
            Arc::new(DirectAdapter::new()),
        ];
        let metadata = Metadata::default();
        let key = balance.hash(&metadata, true);
        let old_expiry = Timestamp::now().as_seconds() + 300;
        cache.lock().unwrap().insert_with_expiry(key, 1, old_expiry);
        assert_eq!(balance.pick(&members, &metadata, "", true), 1);
        assert_eq!(
            cache.lock().unwrap().get_with_expiry(&key).unwrap().1,
            old_expiry
        );

        cache
            .lock()
            .unwrap()
            .insert_with_expiry(key, 1, Timestamp::now().as_seconds());
        let selected = balance.pick(&members, &metadata, "", true);
        let mut entries = cache.lock().unwrap();
        let (index, expiry) = entries.get_with_expiry(&key).unwrap();
        assert_eq!(*index, selected);
        assert!(expiry > old_expiry);
        drop(entries);

        for i in 0..STICKY_CAPACITY.get() {
            let client = Metadata {
                host: format!("client-{i}.example"),
                ..Metadata::default()
            };
            balance.pick(&members, &client, "", true);
        }
        assert!(cache.lock().unwrap().get(&key).is_none());
    }
}
