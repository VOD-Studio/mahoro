//! JLS listener authentication and fallback through the tunnel.

use std::io;
use std::sync::Arc;
use std::time::Duration;

use mahoro_core::config::{JlsListener, split_tunnel_address};
use mahoro_core::tunnel::Tunnel;
use mahoro_tls::jls::{Accepted, JlsServer, TlsStream};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::time::{Instant, sleep_until};

use crate::PrefixedStream;
use crate::tunnel::dial_internal_tcp;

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
    ) -> io::Result<Option<(Box<TlsStream<IO>>, String)>> {
        match self.tls.accept(stream).await? {
            Accepted::Authenticated { stream, user } => Ok(Some((stream, user))),
            Accepted::Fallback { stream, prefix } => {
                let mut inbound = PrefixedStream::new(prefix, stream);
                let mut upstream = dial_internal_tcp(&self.destination, &self.proxy, tunnel)?;
                if self.rate_limit == 0 {
                    tokio::io::copy_bidirectional(&mut inbound, &mut upstream).await?;
                } else {
                    let (client_rx, client_tx) = tokio::io::split(inbound);
                    let (upstream_rx, upstream_tx) = tokio::io::split(upstream);
                    tokio::try_join!(
                        copy_limited(client_rx, upstream_tx, self.rate_limit),
                        copy_limited(upstream_rx, client_tx, self.rate_limit),
                    )?;
                }
                Ok(None)
            }
        }
    }
}

async fn copy_limited(
    mut reader: impl AsyncRead + Unpin,
    mut writer: impl AsyncWrite + Unpin,
    bits_per_second: u64,
) -> io::Result<()> {
    let burst = (bits_per_second / 800).clamp(1, 64 * 1024) as usize;
    let mut buffer = vec![0; burst];
    let mut next = Instant::now();
    loop {
        let amount = reader.read(&mut buffer).await?;
        if amount == 0 {
            return writer.shutdown().await;
        }
        let now = Instant::now();
        let ready = next.max(now);
        next = ready + Duration::from_nanos(amount as u64 * 8_000_000_000 / bits_per_second);
        if ready > now {
            sleep_until(ready).await;
        }
        writer.write_all(&buffer[..amount]).await?;
    }
}
