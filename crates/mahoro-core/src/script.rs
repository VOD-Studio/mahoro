//! Host bindings bridging `mahoro-script` to `CacheStore` (`$persistentStore`, ADR-009)
//! and `TunnelUpstreamDialer` (`$httpClient`, ADR-017 / ADR-018).

use std::collections::BTreeMap;
use std::sync::{Arc, Weak};

use mahoro_mitm::BoxFuture;
use mahoro_mitm::http::Method;
use mahoro_mitm::replay::{DEFAULT_REPLAY_MAX_BODY_SIZE, ReplayEngine, ReplayRequest};
use mahoro_mitm::upstream::{UpstreamTlsConfig, UpstreamTlsConnector};
use mahoro_script::{ScriptHttpClient, ScriptHttpRequest, ScriptHttpResponse, ScriptStore};

use crate::cache::{CacheStore, SCRIPT_STORE_TOTAL_SIZE_LIMIT};
use crate::config::RawConfig;
use crate::mitm::{TunnelUpstreamDialer, build_upstream_tls_connector};
use crate::tunnel::Tunnel;

/// [`ScriptStore`] implementation persisted in [`CacheStore`]'s isolated `script_store` table.
#[derive(Clone, Debug)]
pub struct CacheScriptStore {
    cache: Arc<CacheStore>,
    total_limit: usize,
}

impl CacheScriptStore {
    /// Creates a store backed by `cache` using [`SCRIPT_STORE_TOTAL_SIZE_LIMIT`] (16 MiB).
    #[must_use]
    pub fn new(cache: Arc<CacheStore>) -> Self {
        Self {
            cache,
            total_limit: SCRIPT_STORE_TOTAL_SIZE_LIMIT,
        }
    }

    /// Creates a store with an explicit total table byte budget (useful for tests/custom caps).
    #[must_use]
    pub fn with_total_limit(cache: Arc<CacheStore>, total_limit: usize) -> Self {
        Self { cache, total_limit }
    }
}

impl ScriptStore for CacheScriptStore {
    fn read(&self, key: &str) -> Option<String> {
        self.cache.get_script_store(key).ok().flatten()
    }

    fn write(&self, key: &str, value: &str) -> bool {
        self.cache
            .set_script_store_with_limit(key, value, self.total_limit)
            .is_ok()
    }

    fn remove(&self, key: &str) -> bool {
        self.cache.delete_script_store(key).is_ok()
    }

    fn list(&self) -> Vec<(String, String)> {
        self.cache.list_script_store().unwrap_or_default()
    }
}

/// [`ScriptHttpClient`] routed through [`Tunnel`] with `skip_mitm = true` (preventing
/// recursive script → MITM → script loops), strict upstream TLS verification by default,
/// browser ClientHello fingerprinting (ADR-018), and optional named `policy` override.
#[derive(Clone, Debug)]
pub struct TunnelScriptHttpClient {
    tunnel: Weak<Tunnel>,
    strict_tls: Arc<UpstreamTlsConnector>,
    insecure_tls: Arc<UpstreamTlsConnector>,
    max_response_bytes: usize,
}

impl TunnelScriptHttpClient {
    /// Builds a [`TunnelScriptHttpClient`] inheriting `raw`'s trust roots and fingerprint policy.
    pub fn from_config(raw: &RawConfig, tunnel: &Arc<Tunnel>) -> Result<Self, String> {
        let strict_tls =
            Arc::new(build_upstream_tls_connector(raw).map_err(|error| error.to_string())?);
        let client_fingerprint = (!raw.mitm.client_fingerprint.trim().is_empty())
            .then(|| raw.mitm.client_fingerprint.clone());
        let global_client_fingerprint = (!raw.global_client_fingerprint.trim().is_empty())
            .then(|| raw.global_client_fingerprint.clone());
        let insecure_tls = Arc::new(
            UpstreamTlsConnector::new(
                UpstreamTlsConfig {
                    skip_cert_verify: true,
                    client_fingerprint,
                    global_client_fingerprint,
                    custom_ca_pems: raw.tls.custom_certificates.clone(),
                    ..UpstreamTlsConfig::default()
                }
                .with_h2(raw.mitm.h2),
            )
            .map_err(|error| error.to_string())?,
        );
        Ok(Self {
            tunnel: Arc::downgrade(tunnel),
            strict_tls,
            insecure_tls,
            max_response_bytes: DEFAULT_REPLAY_MAX_BODY_SIZE,
        })
    }

    /// Overrides the maximum response body size buffered for `$httpClient` calls.
    #[must_use]
    pub fn with_max_response_bytes(mut self, max_response_bytes: usize) -> Self {
        self.max_response_bytes = max_response_bytes.max(1);
        self
    }
}

impl ScriptHttpClient for TunnelScriptHttpClient {
    fn fetch<'a>(
        &'a self,
        req: ScriptHttpRequest,
    ) -> BoxFuture<'a, Result<ScriptHttpResponse, String>> {
        let tunnel_weak = self.tunnel.clone();
        let tls = if req.insecure {
            Arc::clone(&self.insecure_tls)
        } else {
            Arc::clone(&self.strict_tls)
        };
        let max_response_bytes = self.max_response_bytes;

        Box::pin(async move {
            let tunnel = tunnel_weak
                .upgrade()
                .ok_or_else(|| "tunnel has retired".to_owned())?;
            if let Some(policy) = req
                .policy
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                && !tunnel.proxies_snapshot().contains_key(policy)
            {
                return Err(format!("unknown proxy policy {policy:?}"));
            }

            let method = Method::from_bytes(req.method.trim().to_ascii_uppercase().as_bytes())
                .map_err(|error| format!("invalid HTTP method {:?}: {error}", req.method))?;

            let mut replay_req = ReplayRequest::standalone(method, req.url);
            replay_req.headers = req.headers;
            replay_req.body = req.body;
            replay_req.timeout = req.timeout;
            replay_req.max_response_bytes = max_response_bytes;
            replay_req.follow_redirects = true;
            replay_req.skip_rewrites = true;

            let dialer = Arc::new(TunnelUpstreamDialer::with_proxy(
                Arc::downgrade(&tunnel),
                req.policy,
            ));
            let resp = ReplayEngine::new(dialer, tls, None, None)
                .execute(replay_req)
                .await
                .map_err(|error| error.to_string())?;

            let mut headers = BTreeMap::new();
            for (k, v) in resp.headers {
                headers
                    .entry(k)
                    .and_modify(|existing: &mut String| {
                        existing.push_str(", ");
                        existing.push_str(&v);
                    })
                    .or_insert(v);
            }

            Ok(ScriptHttpResponse {
                status: resp.status,
                headers,
                body: resp.body,
            })
        })
    }
}
