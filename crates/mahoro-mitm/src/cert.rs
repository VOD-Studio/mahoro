//! Lazy on-demand Leaf Certificate issuer with singleflight deduplication and LRU caching (ADR-018).

use std::collections::HashMap;
use std::fmt;
use std::net::IpAddr;
use std::num::NonZeroUsize;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use lru::LruCache;
use mahoro_tls::ca::default_crypto_provider;
use rcgen::string::Ia5String;
use rcgen::{
    CertificateParams, DistinguishedName, DnType, ExtendedKeyUsagePurpose, IsCa, KeyIdMethod,
    KeyPair, KeyUsagePurpose, PKCS_ECDSA_P256_SHA256, SanType,
};
use rustls::pki_types::PrivateKeyDer;
use rustls::sign::CertifiedKey;
use time::{Duration, OffsetDateTime};
use tokio::sync::watch;

use crate::ca::{RootCa, RootCaStore, random_serial_number};
use crate::{BoxFuture, MitmError};

/// Default maximum number of Leaf Certificates held in [`LazyCertIssuer`].
pub const DEFAULT_CERT_CACHE_CAPACITY: usize = 1024;

const LEAF_BACKDATE_HOURS: i64 = 24;
const LEAF_VALIDITY_DAYS: i64 = 90;
const MAX_COMMON_NAME_LEN: usize = 64;

/// Target identity for which a Leaf Certificate is issued.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum CertIdentity {
    /// Normalized lowercase DNS hostname without trailing dot.
    Dns(String),
    /// Canonical IP address (IPv4-mapped IPv6 addresses collapse to IPv4).
    Ip(IpAddr),
}

impl CertIdentity {
    /// Constructs a normalized DNS identity.
    #[must_use]
    pub fn dns(host: impl AsRef<str>) -> Self {
        let normalized = normalize_host(host.as_ref());
        Self::Dns(normalized)
    }

    /// Constructs a canonical IP identity.
    #[must_use]
    pub fn ip(addr: IpAddr) -> Self {
        Self::Ip(addr.to_canonical())
    }

    /// Resolves an identity from an optional hostname/SNI and fallback destination IP.
    ///
    /// If `host` parses as an IP literal (with optional brackets), it becomes [`Self::Ip`].
    #[must_use]
    pub fn from_host_or_ip(host: Option<&str>, dst_ip: Option<IpAddr>) -> Option<Self> {
        if let Some(raw) = host {
            let trimmed = strip_brackets(raw.trim());
            if !trimmed.is_empty() {
                if let Ok(ip) = trimmed.parse::<IpAddr>() {
                    return Some(Self::ip(ip));
                }
                let normalized = trimmed.trim_end_matches('.').to_ascii_lowercase();
                if !normalized.is_empty() {
                    return Some(Self::Dns(normalized));
                }
            }
        }
        dst_ip.map(Self::ip)
    }

    fn normalized(&self) -> Self {
        match self {
            Self::Dns(host) => Self::dns(host),
            Self::Ip(ip) => Self::ip(*ip),
        }
    }

    /// Returns the subject string representation (hostname or IP literal).
    #[must_use]
    pub fn as_display_string(&self) -> String {
        match self {
            Self::Dns(host) => host.clone(),
            Self::Ip(ip) => ip.to_string(),
        }
    }
}

impl fmt::Display for CertIdentity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Dns(host) => f.write_str(host),
            Self::Ip(ip) => write!(f, "{ip}"),
        }
    }
}

/// Async, dyn-compatible seam for issuing Leaf Certificates on demand.
pub trait CertIssuer: Send + Sync {
    /// Returns a [`CertifiedKey`] valid for `identity`.
    fn issue<'a>(
        &'a self,
        identity: &'a CertIdentity,
    ) -> BoxFuture<'a, Result<Arc<CertifiedKey>, MitmError>>;

    /// Returns the number of cached Leaf Certificates currently retained.
    fn cache_len(&self) -> usize {
        0
    }
}

#[derive(Clone)]
struct IssuedLeaf {
    key: Arc<CertifiedKey>,
    // X.509 encodes whole seconds. Renew at the encoded expiry, not a fractional
    // second later, and reject not-yet-valid keys after a wall-clock rollback.
    validity: std::ops::Range<i64>,
}

impl IssuedLeaf {
    fn is_valid_at(&self, now: OffsetDateTime) -> bool {
        self.validity.contains(&now.unix_timestamp())
    }
}

type FlightKey = (u64, CertIdentity);
type FlightResult = Result<IssuedLeaf, String>;

struct IssuerState {
    generation: u64,
    cache: LruCache<CertIdentity, IssuedLeaf>,
    inflight: HashMap<FlightKey, watch::Receiver<Option<FlightResult>>>,
}

impl IssuerState {
    fn sync_generation(&mut self, generation: u64) {
        if self.generation != generation {
            self.cache.clear();
            self.generation = generation;
        }
    }
}

/// Removes an in-flight singleflight entry if the leader task is cancelled before finishing.
struct InflightGuard<'a> {
    state: &'a Mutex<IssuerState>,
    key: Option<FlightKey>,
}

impl Drop for InflightGuard<'_> {
    fn drop(&mut self) {
        if let Some(key) = self.key.take() {
            let mut guard = self
                .state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            guard.inflight.remove(&key);
        }
    }
}

/// Lazy ECDSA P-256 Leaf Certificate issuer backed by [`RootCaStore`].
///
/// Deduplicates concurrent requests per `(generation, identity)` via singleflight,
/// caches signed keys in a bounded in-memory LRU cache, and flushes cached entries
/// whenever the active Root CA rotates.
pub struct LazyCertIssuer {
    ca_store: Arc<RootCaStore>,
    state: Mutex<IssuerState>,
    mint_count: AtomicU64,
}

impl fmt::Debug for LazyCertIssuer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LazyCertIssuer")
            .field("cache_len", &self.cache_len())
            .field("mint_count", &self.mint_count())
            .finish_non_exhaustive()
    }
}

impl LazyCertIssuer {
    /// Creates an issuer with [`DEFAULT_CERT_CACHE_CAPACITY`].
    #[must_use]
    pub fn new(ca_store: Arc<RootCaStore>) -> Self {
        let capacity = NonZeroUsize::new(DEFAULT_CERT_CACHE_CAPACITY)
            .expect("DEFAULT_CERT_CACHE_CAPACITY is non-zero");
        Self::with_capacity(ca_store, capacity)
    }

    /// Creates an issuer with an explicit bounded LRU cache capacity.
    #[must_use]
    pub fn with_capacity(ca_store: Arc<RootCaStore>, capacity: NonZeroUsize) -> Self {
        let generation = ca_store.generation();
        Self {
            ca_store,
            state: Mutex::new(IssuerState {
                generation,
                cache: LruCache::new(capacity),
                inflight: HashMap::new(),
            }),
            mint_count: AtomicU64::new(0),
        }
    }

    /// Returns the total number of Leaf Certificates signed by this issuer.
    #[must_use]
    pub fn mint_count(&self) -> u64 {
        self.mint_count.load(Ordering::Relaxed)
    }

    /// Returns the number of cached Leaf Certificates for the active Root CA generation.
    #[must_use]
    pub fn cache_len(&self) -> usize {
        let generation = self.ca_store.generation();
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        state.sync_generation(generation);
        state.cache.len()
    }

    async fn issue_inner(
        &self,
        identity: &CertIdentity,
        now: impl Fn() -> OffsetDateTime + Copy + Send + 'static,
    ) -> Result<Arc<CertifiedKey>, MitmError> {
        let normalized = identity.normalized();
        loop {
            let snapshot = self.ca_store.current();
            let key = (snapshot.generation, normalized.clone());

            let leader_tx = {
                let mut state = self
                    .state
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                state.sync_generation(snapshot.generation);
                if let Some(cached) = state.cache.get(&normalized) {
                    if cached.is_valid_at(now()) {
                        return Ok(Arc::clone(&cached.key));
                    }
                    state.cache.pop(&normalized);
                }
                if let Some(rx) = state.inflight.get(&key) {
                    Err(rx.clone())
                } else {
                    let (tx, rx) = watch::channel(None);
                    state.inflight.insert(key.clone(), rx);
                    Ok(tx)
                }
            };

            let tx = match leader_tx {
                Ok(tx) => tx,
                Err(mut rx) => match rx.wait_for(Option::is_some).await {
                    Ok(guard) => {
                        let leaf = guard
                            .as_ref()
                            .expect("wait_for guarantees Some")
                            .clone()
                            .map_err(MitmError::Certificate)?;
                        if leaf.is_valid_at(now()) {
                            return Ok(leaf.key);
                        }
                        continue;
                    }
                    Err(_) => {
                        // Leader was cancelled before publishing; retry so a caller takes over.
                        continue;
                    }
                },
            };

            let mut guard = InflightGuard {
                state: &self.state,
                key: Some(key.clone()),
            };

            let ca = Arc::clone(&snapshot.ca);
            let mint_identity = normalized.clone();
            let minted = tokio::task::spawn_blocking(move || {
                mint_leaf_certificate(&ca, &mint_identity, now())
            })
            .await
            .map_err(|error| {
                MitmError::Crypto(format!("Leaf Certificate signing task failed: {error}"))
            })
            .and_then(|res| res);

            if minted.is_ok() {
                self.mint_count.fetch_add(1, Ordering::Relaxed);
            }

            {
                let mut state = self
                    .state
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                state.inflight.remove(&key);
                guard.key = None;
                let latest_generation = self.ca_store.generation();
                state.sync_generation(latest_generation);
                if let Ok(leaf) = &minted
                    && latest_generation == snapshot.generation
                {
                    state.cache.put(normalized.clone(), leaf.clone());
                }
            }

            let shared_result = minted.as_ref().cloned().map_err(ToString::to_string);
            tx.send_replace(Some(shared_result));
            let leaf = minted?;
            if leaf.is_valid_at(now()) {
                return Ok(leaf.key);
            }
        }
    }
}

impl CertIssuer for LazyCertIssuer {
    fn issue<'a>(
        &'a self,
        identity: &'a CertIdentity,
    ) -> BoxFuture<'a, Result<Arc<CertifiedKey>, MitmError>> {
        Box::pin(self.issue_inner(identity, OffsetDateTime::now_utc))
    }

    fn cache_len(&self) -> usize {
        LazyCertIssuer::cache_len(self)
    }
}

fn mint_leaf_certificate(
    ca: &RootCa,
    identity: &CertIdentity,
    now: OffsetDateTime,
) -> Result<IssuedLeaf, MitmError> {
    let key_pair = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256)
        .map_err(|error| MitmError::Crypto(format!("generate leaf ECDSA P-256 key: {error}")))?;
    let serial_number = random_serial_number()?;
    let issuer = ca.to_rcgen_issuer()?;

    let mut params = CertificateParams::default();
    let mut dn = DistinguishedName::new();
    let display_name = identity.as_display_string();
    if display_name.len() <= MAX_COMMON_NAME_LEN {
        dn.push(DnType::CommonName, &display_name);
    }
    params.distinguished_name = dn;
    params.is_ca = IsCa::ExplicitNoCa;
    params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
    params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
    params.use_authority_key_identifier_extension = true;
    params.key_identifier_method = KeyIdMethod::Sha256;
    params.serial_number = Some(serial_number);
    params.not_before = now - Duration::hours(LEAF_BACKDATE_HOURS);
    params.not_after = now + Duration::days(LEAF_VALIDITY_DAYS);
    let validity = params.not_before.unix_timestamp()..params.not_after.unix_timestamp();
    params.subject_alt_names = vec![match identity {
        CertIdentity::Dns(host) => {
            let ia5 = Ia5String::try_from(host.as_str()).map_err(|error| {
                MitmError::Certificate(format!("invalid DNS SAN {host:?}: {error}"))
            })?;
            SanType::DnsName(ia5)
        }
        CertIdentity::Ip(ip) => SanType::IpAddress(*ip),
    }];

    let cert = params
        .signed_by(&key_pair, &issuer)
        .map_err(|error| MitmError::Crypto(format!("sign Leaf Certificate: {error}")))?;
    let cert_der = cert.der().clone();
    let key_der = PrivateKeyDer::Pkcs8(key_pair.serialize_der().into());
    let signing_key = default_crypto_provider()
        .key_provider
        .load_private_key(key_der)
        .map_err(|error| MitmError::Crypto(format!("load leaf signing key: {error}")))?;

    Ok(IssuedLeaf {
        key: Arc::new(CertifiedKey::new(vec![cert_der], signing_key)),
        validity,
    })
}

fn strip_brackets(value: &str) -> &str {
    value
        .strip_prefix('[')
        .and_then(|inner| inner.strip_suffix(']'))
        .unwrap_or(value)
}

fn normalize_host(host: &str) -> String {
    strip_brackets(host.trim())
        .trim_end_matches('.')
        .to_ascii_lowercase()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn cached_leaf_is_renewed_once_at_encoded_expiry() {
        let ca = Arc::new(RootCa::generate().unwrap());
        let issuer = LazyCertIssuer::new(Arc::new(RootCaStore::new(ca)));
        let id = CertIdentity::dns("renew.example");
        let start = OffsetDateTime::now_utc()
            .replace_nanosecond(500_000_000)
            .unwrap();
        let first = issuer.issue_inner(&id, move || start).await.unwrap();
        let (_, cert) = x509_parser::parse_x509_certificate(&first.cert[0]).unwrap();
        let expiry =
            OffsetDateTime::from_unix_timestamp(cert.validity().not_after.timestamp()).unwrap();
        let before = issuer
            .issue_inner(&id, move || expiry - Duration::SECOND)
            .await
            .unwrap();
        assert!(Arc::ptr_eq(&first, &before));

        let (a, b) = tokio::join!(
            issuer.issue_inner(&id, move || expiry),
            issuer.issue_inner(&id, move || expiry),
        );
        let renewed = a.unwrap();
        assert!(!Arc::ptr_eq(&first, &renewed));
        assert!(Arc::ptr_eq(&renewed, &b.unwrap()));
        assert_eq!(issuer.mint_count(), 2);
        assert_eq!(issuer.cache_len(), 1);
        let (_, cert) = x509_parser::parse_x509_certificate(&renewed.cert[0]).unwrap();
        assert!(cert.validity().not_after.timestamp() > expiry.unix_timestamp());

        let day_after = issuer
            .issue_inner(&id, move || expiry + Duration::DAY)
            .await
            .unwrap();
        assert!(Arc::ptr_eq(&renewed, &day_after));
        let rewound = issuer.issue_inner(&id, move || start).await.unwrap();
        assert!(!Arc::ptr_eq(&renewed, &rewound));
    }
}
