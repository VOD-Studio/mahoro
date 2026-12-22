use std::net::SocketAddr;
use std::sync::atomic::{AtomicUsize, Ordering};

use mahoro_mitm::upstream::{BoxedStream, UpstreamDialer, UpstreamTarget};
use mahoro_mitm::{BoxFuture, MitmError};
use tokio::net::TcpStream;

pub(super) struct CountingDialer {
    origin_addr: SocketAddr,
    calls: AtomicUsize,
}

impl CountingDialer {
    pub(super) fn new(origin_addr: SocketAddr) -> Self {
        Self {
            origin_addr,
            calls: AtomicUsize::new(0),
        }
    }

    pub(super) fn count(&self) -> usize {
        self.calls.load(Ordering::SeqCst)
    }
}

impl UpstreamDialer for CountingDialer {
    fn dial<'a>(
        &'a self,
        _target: &'a UpstreamTarget,
    ) -> BoxFuture<'a, Result<BoxedStream, MitmError>> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        let addr = self.origin_addr;
        Box::pin(async move {
            let stream = TcpStream::connect(addr)
                .await
                .map_err(|error| MitmError::Upstream(format!("connect {addr}: {error}")))?;
            Ok(Box::new(stream) as BoxedStream)
        })
    }
}
