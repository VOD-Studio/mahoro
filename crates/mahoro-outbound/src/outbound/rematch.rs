use std::io;
use std::net::{Ipv4Addr, SocketAddr};

use mahoro_common::metadata::Metadata;

use crate::adapter::{
    BoxFuture, BoxedStream, DelayHistory, DelayStore, DialContext, ProxyAdapter, ProxyType,
    RematchTarget, TrackedDatagram, discard_datagram, terminal_stream,
};

pub(super) struct RematchAdapter {
    name: String,
    target: RematchTarget,
    delays: DelayStore,
}

impl RematchAdapter {
    pub(super) fn new(name: String, target: RematchTarget) -> Self {
        Self {
            name,
            target,
            delays: DelayStore::new(),
        }
    }
}

impl ProxyAdapter for RematchAdapter {
    fn name(&self) -> &str {
        &self.name
    }

    fn proxy_type(&self) -> ProxyType {
        ProxyType::Rematch
    }

    fn support_udp(&self) -> bool {
        true
    }

    fn rematch_target(&self) -> Option<&RematchTarget> {
        Some(&self.target)
    }

    fn dial_tcp<'a>(
        &'a self,
        _metadata: &'a Metadata,
        _ctx: &'a DialContext,
    ) -> BoxFuture<'a, io::Result<BoxedStream>> {
        Box::pin(async { Ok(terminal_stream(None)) })
    }

    fn dial_datagram<'a>(
        &'a self,
        _metadata: &'a Metadata,
        _ctx: &'a DialContext,
    ) -> BoxFuture<'a, io::Result<TrackedDatagram>> {
        Box::pin(async {
            Ok(discard_datagram(
                self,
                SocketAddr::from((Ipv4Addr::UNSPECIFIED, 0)),
            ))
        })
    }

    fn delay_store(&self) -> Option<&DelayStore> {
        Some(&self.delays)
    }

    fn record_delay(&self, delay_ms: u16) {
        self.delays.push(delay_ms);
    }

    fn delay_history(&self) -> Vec<DelayHistory> {
        self.delays.history()
    }
}
