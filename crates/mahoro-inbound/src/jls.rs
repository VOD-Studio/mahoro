//! JLS listener authentication and fallback through the tunnel.

use std::io;
use std::sync::Arc;

use mahoro_core::config::{JlsListener, split_tunnel_address};
use mahoro_core::inner::connect_tcp_address_scoped;
use mahoro_core::tunnel::Tunnel;
use mahoro_tls::jls::{Accepted, JlsServer, TlsStream};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::sync::watch;
use tokio::task::JoinSet;

use crate::PrefixedStream;
use crate::tunnel::relay_fallback;

pub struct JlsService {
    tls: JlsServer,
    destination: String,
    proxy: String,
    rate_limit: u64,
}

impl JlsService {
    pub fn new(options: &JlsListener) -> Result<Self, String> {
        if options.destination.is_empty() {
            return Err("jls: dest is required".to_owned());
        }
        let (host, _) = split_tunnel_address(&options.destination)
            .ok_or_else(|| format!("jls: invalid dest address: {}", options.destination))?;
        if options.users.is_empty() {
            return Err("jls: at least one user is required".to_owned());
        }
        for (user, password) in &options.users {
            if user.is_empty() {
                return Err("jls: username is required".to_owned());
            }
            if password.is_empty() {
                return Err("jls: password is required".to_owned());
            }
        }
        let sni = if options.sni.is_empty() {
            host
        } else {
            &options.sni
        };
        let tls = JlsServer::new(sni, &options.users, &options.alpn)
            .map_err(|error| error.to_string())?;
        Ok(Self {
            tls,
            destination: options.destination.clone(),
            proxy: options.proxy.clone(),
            rate_limit: options.rate_limit,
        })
    }

    pub async fn accept<IO: AsyncRead + AsyncWrite + Unpin>(
        &self,
        stream: IO,
        tunnel: Arc<Tunnel>,
        listener_shutdown: Option<watch::Receiver<()>>,
    ) -> io::Result<Option<(Box<TlsStream<IO>>, String)>> {
        let handshake = async {
            match self.tls.accept(stream).await? {
                Accepted::Authenticated { stream, user } => Ok(Some((stream, user))),
                Accepted::Fallback { stream, prefix } => {
                    let inbound = PrefixedStream::new(prefix, stream);
                    let mut tasks = JoinSet::new();
                    let upstream = connect_tcp_address_scoped(
                        &tunnel,
                        &self.destination,
                        &self.proxy,
                        &mut tasks,
                    )?;
                    relay_fallback(inbound, upstream, self.rate_limit).await?;
                    Ok(None)
                }
            }
        };
        if let Some(mut shutdown) = listener_shutdown {
            tokio::select! {
                biased;
                _ = shutdown.changed() => Ok(None),
                result = handshake => result,
            }
        } else {
            handshake.await
        }
    }
}
