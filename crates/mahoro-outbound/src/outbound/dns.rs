//! Named outbound that hands TCP and UDP DNS queries to the daemon's resolver.

use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};

use mahoro_common::buffer_pool::PooledBuffer;
use mahoro_common::constant::LogLevel;
use mahoro_common::metadata::Metadata;
use mahoro_dns::server::{SAFE_RELAY_SIZE, relay_dns_message};
use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream};
use tokio::sync::{Mutex, mpsc};

use crate::adapter::{
    BoxFuture, BoxedStream, DatagramSocket, DelayHistory, DelayStore, DialContext, DnsService,
    ProxyAdapter, ProxyType, TrackedDatagram,
};

const TCP_QUERY_LIMIT: usize = if cfg!(feature = "low-memory") {
    8 * 1024
} else {
    16 * 1024
};
const UNRESOLVED_DESTINATION: IpAddr = IpAddr::V4(Ipv4Addr::new(127, 0, 0, 2));

pub(super) struct DnsAdapter {
    name: String,
    delays: DelayStore,
}

impl DnsAdapter {
    pub(super) fn new(name: String) -> Self {
        Self {
            name,
            delays: DelayStore::default(),
        }
    }
}

impl ProxyAdapter for DnsAdapter {
    fn name(&self) -> &str {
        &self.name
    }

    fn proxy_type(&self) -> ProxyType {
        ProxyType::Dns
    }

    fn support_udp(&self) -> bool {
        true
    }

    fn dial_tcp<'a>(
        &'a self,
        _metadata: &'a Metadata,
        ctx: &'a DialContext,
    ) -> BoxFuture<'a, io::Result<BoxedStream>> {
        Box::pin(async move {
            let (client, relay) = tokio::io::duplex(4096);
            tokio::spawn(relay_stream(relay, ctx.dns_service()));
            Ok(Box::new(client) as BoxedStream)
        })
    }

    fn dial_datagram<'a>(
        &'a self,
        metadata: &'a Metadata,
        ctx: &'a DialContext,
    ) -> BoxFuture<'a, io::Result<TrackedDatagram>> {
        Box::pin(async move {
            ctx.log(LogLevel::Debug, || {
                format!(
                    "[DNS] hijack udp:{} from {}",
                    metadata.remote_address(),
                    metadata.source_address(),
                )
            });
            let (replies, inbox) = mpsc::channel(1);
            Ok(TrackedDatagram {
                socket: Box::new(DnsDatagram {
                    service: ctx.dns_service(),
                    replies,
                    inbox: Mutex::new(inbox),
                }),
                destination: datagram_destination(metadata),
                direct_ip_preference: None,
                chain: crate::adapter::display_chain(self.name()),
                provider_chain: crate::adapter::provider_chain(self.provider_name()),
                remote_destination: String::new(),
            })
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

async fn relay_stream(mut stream: DuplexStream, service: DnsService) -> io::Result<()> {
    let mut query = PooledBuffer::new(TCP_QUERY_LIMIT);
    while let Ok(size) = stream.read_u16().await {
        let Some(wire) = query.get_mut(..usize::from(size)) else {
            break;
        };
        stream.read_exact(wire).await?;
        let resolver = service().ok_or(io::ErrorKind::BrokenPipe)?;
        let reply = relay_dns_message(&resolver, wire, false)
            .await
            .map_err(io::Error::other)?;
        stream
            .write_u16(u16::try_from(reply.len()).map_err(io::Error::other)?)
            .await?;
        stream.write_all(&reply).await?;
    }
    Ok(())
}

fn datagram_destination(metadata: &Metadata) -> SocketAddr {
    SocketAddr::new(
        metadata
            .dst_ip
            .unwrap_or(UNRESOLVED_DESTINATION)
            .to_canonical(),
        metadata.dst_port,
    )
}

struct DnsDatagram {
    service: DnsService,
    replies: mpsc::Sender<(Vec<u8>, SocketAddr)>,
    inbox: Mutex<mpsc::Receiver<(Vec<u8>, SocketAddr)>>,
}

impl DatagramSocket for DnsDatagram {
    fn resolve_target<'a>(
        &'a self,
        metadata: &'a Metadata,
    ) -> Option<BoxFuture<'a, io::Result<SocketAddr>>> {
        Some(Box::pin(async { Ok(datagram_destination(metadata)) }))
    }

    fn send_to<'a>(
        &'a self,
        payload: &'a [u8],
        target: SocketAddr,
    ) -> BoxFuture<'a, io::Result<usize>> {
        Box::pin(async move {
            let size = payload.len();
            if size <= usize::from(SAFE_RELAY_SIZE) {
                let query = payload.to_vec();
                let service = self.service.clone();
                let replies = self.replies.clone();
                tokio::spawn(async move {
                    tokio::select! {
                        () = replies.closed() => {}
                        () = async {
                            if let Some(resolver) = service()
                                && let Ok(reply) = relay_dns_message(&resolver, &query, true).await
                            {
                                let _ = replies.send((reply, target)).await;
                            }
                        } => {}
                    }
                });
            }
            Ok(size)
        })
    }

    fn recv_from<'a>(
        &'a self,
        buffer: &'a mut [u8],
    ) -> BoxFuture<'a, io::Result<(usize, SocketAddr)>> {
        Box::pin(async move {
            let (reply, source) = self
                .inbox
                .lock()
                .await
                .recv()
                .await
                .ok_or(io::ErrorKind::BrokenPipe)?;
            let size = buffer.len().min(reply.len());
            buffer[..size].copy_from_slice(&reply[..size]);
            Ok((size, source))
        })
    }
}
