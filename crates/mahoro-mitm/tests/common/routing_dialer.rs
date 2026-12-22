use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Mutex;

use mahoro_mitm::upstream::{BoxedStream, UpstreamDialer, UpstreamTarget};
use mahoro_mitm::{BoxFuture, MitmError};
use tokio::net::TcpStream;

pub(super) struct RoutingDialer {
    routes: HashMap<(String, u16), SocketAddr>,
    default_addr: SocketAddr,
    pub(super) recorded: Mutex<Vec<UpstreamTarget>>,
}

impl RoutingDialer {
    pub(super) fn with_routes(
        default_addr: SocketAddr,
        routes: HashMap<(String, u16), SocketAddr>,
    ) -> Self {
        Self {
            routes,
            default_addr,
            recorded: Mutex::new(Vec::new()),
        }
    }

    pub(super) fn dial_count(&self) -> usize {
        self.recorded.lock().unwrap().len()
    }
}

impl UpstreamDialer for RoutingDialer {
    fn dial<'a>(
        &'a self,
        target: &'a UpstreamTarget,
    ) -> BoxFuture<'a, Result<BoxedStream, MitmError>> {
        self.recorded.lock().unwrap().push(target.clone());
        let addr = self
            .routes
            .get(&(target.host.to_ascii_lowercase(), target.port))
            .copied()
            .unwrap_or(self.default_addr);
        Box::pin(async move {
            let stream = TcpStream::connect(addr)
                .await
                .map_err(|e| MitmError::Upstream(format!("connect {addr}: {e}")))?;
            Ok(Box::new(stream) as BoxedStream)
        })
    }
}
