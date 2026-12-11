//! REALITY listener authentication and routed cover fallback through the tunnel.

use std::io;
use std::sync::Arc;

use mahoro_core::config::{RealityFallbackLimit, RealityListener};
use mahoro_core::inner::connect_tcp_address;
use mahoro_core::tunnel::Tunnel;
use mahoro_tls::reality::{
    RealityLimitFallback, RealityServer, RealityServerConfig, RealityServerStream,
};
use tokio::io::{AsyncRead, AsyncWrite};

pub struct RealityService {
    server: RealityServer,
    destination: String,
    proxy: String,
}

impl RealityService {
    pub fn new(options: &RealityListener) -> Result<Self, String> {
        let to_limit = |limit: RealityFallbackLimit| RealityLimitFallback {
            after_bytes: limit.after_bytes,
            bytes_per_sec: limit.bytes_per_sec,
            burst_bytes_per_sec: limit.burst_bytes_per_sec,
        };
        let config = RealityServerConfig::build(
            &options.private_key,
            &options.short_ids,
            &options.server_names,
            options.max_time_difference,
            to_limit(options.limit_fallback_upload),
            to_limit(options.limit_fallback_download),
        )?;
        Ok(Self {
            server: RealityServer::new(config),
            destination: options.destination.clone(),
            proxy: options.proxy.clone(),
        })
    }

    pub async fn accept<IO: AsyncRead + AsyncWrite + Unpin>(
        &self,
        stream: IO,
        tunnel: Arc<Tunnel>,
    ) -> io::Result<Option<RealityServerStream<IO>>> {
        let dest = connect_tcp_address(&tunnel, &self.destination, &self.proxy)?;
        self.server.accept(stream, dest).await
    }
}
