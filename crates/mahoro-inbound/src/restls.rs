//! Restls listeners and their routed TLS upstream.

use std::io;
use std::sync::Arc;

use mahoro_core::config::{RestlsListener, split_tunnel_address};
use mahoro_core::inner::connect_tcp_address_scoped;
use mahoro_core::tunnel::Tunnel;
use mahoro_transport::restls::{Accepted, RestlsServer};
use mahoro_transport::sing_mux::MuxStream;
use tokio::io::DuplexStream;
use tokio::sync::watch;

use crate::tunnel::relay_fallback;

pub struct RestlsService {
    transport: Result<RestlsServer, String>,
    destination: String,
    proxy: String,
    rate_limit: u64,
}

impl RestlsService {
    pub fn new(options: &RestlsListener) -> Self {
        let destination = &options.destination;
        let destination = if split_tunnel_address(destination).is_some() {
            destination.clone()
        } else if destination.contains(':') {
            format!("[{destination}]:443")
        } else {
            format!("{destination}:443")
        };
        Self {
            transport: RestlsServer::new(
                &options.password,
                &options.script,
                options.min_record_len,
            ),
            destination,
            proxy: options.proxy.clone(),
            rate_limit: options.rate_limit,
        }
    }

    pub async fn accept(
        &self,
        inbound: impl MuxStream + 'static,
        tunnel: Arc<Tunnel>,
        listener_shutdown: Option<watch::Receiver<()>>,
    ) -> io::Result<Option<DuplexStream>> {
        let upstream = connect_tcp_address_scoped(&tunnel, &self.destination, &self.proxy)?;
        let transport = self
            .transport
            .as_ref()
            .map_err(|error| io::Error::other(error.clone()))?;
        match transport
            .accept(inbound, upstream, listener_shutdown)
            .await?
        {
            Accepted::Authenticated(stream) => Ok(Some(stream)),
            Accepted::Fallback(inbound, upstream) => {
                relay_fallback(inbound, upstream, self.rate_limit).await?;
                Ok(None)
            }
        }
    }
}
