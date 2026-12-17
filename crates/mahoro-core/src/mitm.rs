//! Pre-dial TLS MITM Interception runtime and [`Tunnel`]-backed upstream dialer (ADR-017, ADR-018).

use std::fmt;
use std::net::IpAddr;
use std::sync::{Arc, Weak};

use mahoro_common::metadata::{InboundType, Metadata, Network};
use mahoro_mitm::ca::RootCaStore;
use mahoro_mitm::cert::LazyCertIssuer;
use mahoro_mitm::engine::{MitmEngine, MitmEngineConfig};
use mahoro_mitm::http_engine::HttpEngine;
use mahoro_mitm::interceptor::Interceptor;
use mahoro_mitm::matcher::HostPortMatcher;
use mahoro_mitm::upstream::{
    BoxedStream, UpstreamDialer, UpstreamTarget, UpstreamTlsConfig, UpstreamTlsConnector,
};
use mahoro_mitm::{BoxFuture, MitmError};

use crate::config::RawConfig;
use crate::tunnel::Tunnel;

/// Runtime state for pre-dial TLS MITM Interception attached to a [`Tunnel`].
pub struct MitmRuntime {
    /// Compiled hostname and port inclusion/exclusion matcher.
    pub matcher: Arc<HostPortMatcher>,
    /// Core TLS terminator and HTTP Engine dispatcher.
    pub engine: Arc<MitmEngine>,
    /// Reload-safe Root CA store backing the Leaf Certificate issuer.
    pub ca_store: Arc<RootCaStore>,
    /// Whether matched UDP 443 QUIC connections should be downgraded to TCP.
    pub quic_downgrade: bool,
    /// Whether repeated client TLS certificate alerts trigger client-scoped Pinning Bypass.
    pub auto_bypass_on_pinning: bool,
}

impl fmt::Debug for MitmRuntime {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MitmRuntime")
            .field("matcher", &self.matcher)
            .field("engine", &self.engine)
            .field("ca_generation", &self.ca_store.generation())
            .field("quic_downgrade", &self.quic_downgrade)
            .field("auto_bypass_on_pinning", &self.auto_bypass_on_pinning)
            .finish_non_exhaustive()
    }
}

impl MitmRuntime {
    /// Builds a [`MitmRuntime`] from configuration, a compiled matcher, a reload-safe Root CA
    /// store, and a weak reference to `tunnel` for upstream dialing (avoiding `Arc` cycles).
    pub fn from_config(
        raw: &RawConfig,
        matcher: Arc<HostPortMatcher>,
        ca_store: Arc<RootCaStore>,
        tunnel: &Arc<Tunnel>,
        interceptor: Arc<dyn Interceptor>,
    ) -> Result<Self, MitmError> {
        let client_fingerprint = (!raw.mitm.client_fingerprint.trim().is_empty())
            .then(|| raw.mitm.client_fingerprint.clone());
        let global_client_fingerprint = (!raw.global_client_fingerprint.trim().is_empty())
            .then(|| raw.global_client_fingerprint.clone());
        let upstream_tls = UpstreamTlsConnector::new(
            UpstreamTlsConfig {
                skip_cert_verify: raw.mitm.skip_cert_verify,
                client_fingerprint,
                global_client_fingerprint,
                custom_ca_pems: raw.tls.custom_certificates.clone(),
                ..UpstreamTlsConfig::default()
            }
            .with_h2(raw.mitm.h2),
        )?;
        let dialer = Arc::new(TunnelUpstreamDialer::new(Arc::downgrade(tunnel)));
        let http_engine = Arc::new(HttpEngine::new(
            dialer,
            Arc::new(upstream_tls),
            Arc::clone(&interceptor),
        ));
        let cert_issuer = Arc::new(LazyCertIssuer::new(Arc::clone(&ca_store)));
        let engine = Arc::new(MitmEngine::new(
            cert_issuer,
            http_engine,
            interceptor,
            MitmEngineConfig {
                h2_enabled: raw.mitm.h2,
            },
        ));
        Ok(Self {
            matcher,
            engine,
            ca_store,
            quic_downgrade: raw.mitm.quic_downgrade,
            auto_bypass_on_pinning: raw.mitm.auto_bypass_on_pinning,
        })
    }
}

/// [`UpstreamDialer`] that routes and dials MITM upstream TCP connections through a [`Tunnel`].
///
/// Stores a [`Weak`] reference to the owning [`Tunnel`] to avoid reference cycles, and tags
/// outbound [`Metadata`] with `skip_mitm = true` so upstream sub-connections never recursively
/// trigger MITM Interception.
#[derive(Clone, Debug)]
pub struct TunnelUpstreamDialer {
    tunnel: Weak<Tunnel>,
}

impl TunnelUpstreamDialer {
    /// Creates a dialer backed by a weak handle to `tunnel`.
    #[must_use]
    pub fn new(tunnel: Weak<Tunnel>) -> Self {
        Self { tunnel }
    }
}

impl UpstreamDialer for TunnelUpstreamDialer {
    fn dial<'a>(
        &'a self,
        target: &'a UpstreamTarget,
    ) -> BoxFuture<'a, Result<BoxedStream, MitmError>> {
        Box::pin(async move {
            let tunnel = self
                .tunnel
                .upgrade()
                .ok_or_else(|| MitmError::Upstream("MITM tunnel has retired".to_owned()))?;
            let metadata = target_to_metadata(target);
            let stream = tunnel
                .dial_mitm_upstream(metadata)
                .await
                .map_err(|error| MitmError::Upstream(error.to_string()))?;
            Ok(Box::new(stream) as BoxedStream)
        })
    }
}

fn target_to_metadata(target: &UpstreamTarget) -> Metadata {
    let trimmed = target.host.trim();
    let unbracketed = trimmed
        .strip_prefix('[')
        .and_then(|inner| inner.strip_suffix(']'))
        .unwrap_or(trimmed);
    let literal_ip = unbracketed
        .parse::<IpAddr>()
        .ok()
        .map(|ip| ip.to_canonical());
    let host = if literal_ip.is_some() {
        String::new()
    } else {
        unbracketed.trim_end_matches('.').to_owned()
    };
    let dst_ip = literal_ip.or_else(|| target.dst_ip.map(|ip| ip.to_canonical()));
    Metadata {
        network: Network::Tcp,
        inbound_type: InboundType::Inner,
        host,
        dst_ip,
        dst_port: target.port,
        skip_mitm: true,
        ..Metadata::default()
    }
}
