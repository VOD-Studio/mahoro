use std::io;
use std::net::{Ipv4Addr, SocketAddr};

use mahoro_common::metadata::Metadata;

use crate::adapter::{
    BoxFuture, BoxedStream, DatagramSocket, DelayHistory, DelayStore, DialContext, ProxyAdapter,
    ProxyType, RematchTarget, TrackedDatagram,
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
        Box::pin(async {
            let (stream, peer) = tokio::io::duplex(1);
            drop(peer);
            Ok(Box::new(stream) as BoxedStream)
        })
    }

    fn dial_datagram<'a>(
        &'a self,
        _metadata: &'a Metadata,
        _ctx: &'a DialContext,
    ) -> BoxFuture<'a, io::Result<TrackedDatagram>> {
        Box::pin(async {
            Ok(TrackedDatagram {
                socket: Box::new(DiscardDatagram),
                destination: SocketAddr::from((Ipv4Addr::UNSPECIFIED, 0)),
                direct_ip_preference: None,
                chain: vec![self.name.clone()],
                provider_chain: vec![self.provider_name().to_owned()],
                remote_destination: String::new(),
            })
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

struct DiscardDatagram;

impl DatagramSocket for DiscardDatagram {
    fn send_to<'a>(
        &'a self,
        payload: &'a [u8],
        _target: SocketAddr,
    ) -> BoxFuture<'a, io::Result<usize>> {
        Box::pin(async { Ok(payload.len()) })
    }

    fn recv_from<'a>(
        &'a self,
        _buffer: &'a mut [u8],
    ) -> BoxFuture<'a, io::Result<(usize, SocketAddr)>> {
        Box::pin(async { Err(io::ErrorKind::UnexpectedEof.into()) })
    }
}
