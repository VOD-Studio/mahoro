//! Built-in terminal outbound adapters (`REJECT`, `REJECT-DROP`, `PASS`, `PASS-RULE`).

use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};

use mahoro_common::metadata::Metadata;
use mahoro_net::dialer::DEFAULT_TCP_TIMEOUT;

use crate::adapter::{
    BoxFuture, BoxedStream, DelayHistory, DelayStore, DialContext, ProxyAdapter, ProxyType,
    TrackedDatagram, discard_datagram, terminal_stream,
};

/// Reject outbound (`REJECT`, `REJECT-DROP`, `PASS`).
#[derive(Debug)]
pub struct RejectAdapter {
    name: String,
    kind: ProxyType,
    delays: DelayStore,
}

impl RejectAdapter {
    #[must_use]
    pub fn reject() -> Self {
        Self::named("REJECT".to_owned())
    }

    pub(super) fn named(name: String) -> Self {
        Self {
            name,
            kind: ProxyType::Reject,
            delays: DelayStore::new(),
        }
    }

    #[must_use]
    pub fn reject_drop() -> Self {
        Self {
            name: "REJECT-DROP".to_string(),
            kind: ProxyType::RejectDrop,
            delays: DelayStore::new(),
        }
    }

    #[must_use]
    pub fn pass() -> Self {
        Self {
            name: "PASS".to_string(),
            kind: ProxyType::Pass,
            delays: DelayStore::new(),
        }
    }

    pub fn pass_rule() -> Self {
        Self {
            name: "PASS-RULE".to_owned(),
            kind: ProxyType::PassRule,
            delays: DelayStore::new(),
        }
    }
}

impl ProxyAdapter for RejectAdapter {
    fn name(&self) -> &str {
        &self.name
    }
    fn proxy_type(&self) -> ProxyType {
        self.kind
    }
    fn support_udp(&self) -> bool {
        true
    }
    fn dial_tcp<'a>(
        &'a self,
        _metadata: &'a Metadata,
        _ctx: &'a DialContext,
    ) -> BoxFuture<'a, io::Result<BoxedStream>> {
        Box::pin(async {
            let delay = (self.kind == ProxyType::RejectDrop).then(|| 12 * DEFAULT_TCP_TIMEOUT);
            Ok(terminal_stream(delay))
        })
    }
    fn dial_datagram<'a>(
        &'a self,
        metadata: &'a Metadata,
        _ctx: &'a DialContext,
    ) -> BoxFuture<'a, io::Result<TrackedDatagram>> {
        Box::pin(async {
            let ip = metadata.dst_ip.unwrap_or(IpAddr::V4(Ipv4Addr::UNSPECIFIED));
            Ok(discard_datagram(
                self,
                SocketAddr::new(ip, metadata.dst_port),
            ))
        })
    }
    fn record_delay(&self, delay_ms: u16) {
        self.delays.push(delay_ms);
    }
    fn delay_history(&self) -> Vec<DelayHistory> {
        self.delays.history()
    }
    fn delay_store(&self) -> Option<&DelayStore> {
        Some(&self.delays)
    }
}
