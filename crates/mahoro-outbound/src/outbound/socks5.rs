//! SOCKS5 outbound adapter.

use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};

use mahoro_common::metadata::Metadata;
use mahoro_dns::resolver::IpFamily;
use mahoro_tls::client::TlsClientOptions;
use mahoro_transport::socks5::{
    CMD_CONNECT, CMD_UDP_ASSOCIATE, Socks5User, SocksAddr, client_handshake, decode_udp_packet,
    encode_udp_packet,
};
use tokio::sync::Mutex;

use super::{DatagramRelay, StreamNetwork, StreamTls, dial_server_stream, metadata_to_socks_addr};
use crate::adapter::{
    BoxFuture, BoxedStream, DatagramSocket, DelayHistory, DelayStore, DialContext, ProxyAdapter,
    ProxyType, TrackedDatagram, resolve_udp_target,
};

#[derive(Debug)]
pub struct Socks5Adapter {
    name: String,
    server: String,
    port: u16,
    user: Option<Socks5User>,
    tls: Option<TlsClientOptions>,
    udp: bool,
    delays: DelayStore,
}

impl Socks5Adapter {
    #[must_use]
    pub fn new(
        name: String,
        server: String,
        port: u16,
        user: Option<Socks5User>,
        tls: Option<TlsClientOptions>,
        udp: bool,
    ) -> Self {
        Self {
            name,
            server,
            port,
            user,
            tls,
            udp,
            delays: DelayStore::new(),
        }
    }

    async fn connect(&self, ctx: &DialContext) -> io::Result<BoxedStream> {
        dial_server_stream(
            &self.server,
            self.port,
            self.tls.as_ref().map(StreamTls::from),
            &StreamNetwork::Tcp,
            ctx,
        )
        .await
    }

    async fn relay_address(&self, reply: SocksAddr, ctx: &DialContext) -> io::Result<SocketAddr> {
        let address = reply.to_socket_addr().ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid SOCKS5 UDP relay address",
            )
        })?;
        let mut ip = address.ip().to_canonical();
        if ip.is_unspecified() {
            ip = match self.server.parse::<IpAddr>() {
                Ok(ip) => ip,
                Err(_) => ctx
                    .resolver
                    .resolve_proxy_host(&self.server, None)
                    .await
                    .map_err(io::Error::other)?
                    .choose_ip(IpFamily::V4)
                    .ok_or_else(|| io::Error::other("SOCKS5 UDP relay server did not resolve"))?,
            };
        }
        Ok(SocketAddr::new(ip.to_canonical(), address.port()))
    }
}

struct Socks5Datagram {
    control: Mutex<BoxedStream>,
    relay: DatagramRelay,
}

impl DatagramSocket for Socks5Datagram {
    fn recv_buffer_size(&self) -> usize {
        self.relay.socket.recv_buffer_size()
    }

    fn send_to<'a>(
        &'a self,
        payload: &'a [u8],
        target: SocketAddr,
    ) -> BoxFuture<'a, io::Result<usize>> {
        Box::pin(async move {
            let packet = encode_udp_packet(&SocksAddr::from_socket_addr(target), payload)?;
            self.relay.send(&packet).await?;
            Ok(payload.len())
        })
    }

    fn recv_from<'a>(
        &'a self,
        buffer: &'a mut [u8],
    ) -> BoxFuture<'a, io::Result<(usize, SocketAddr)>> {
        Box::pin(async move {
            let control_closed = async {
                let mut control = self.control.lock().await;
                tokio::io::copy(&mut *control, &mut tokio::io::sink()).await?;
                Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "SOCKS5 UDP control stream closed",
                ))
            };
            let size = tokio::select! {
                biased;
                closed = control_closed => return closed,
                datagram = self.relay.recv(buffer) => datagram?,
            };
            let (source, payload) = decode_udp_packet(&buffer[..size])?;
            let source = source.to_socket_addr().ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::InvalidData,
                    "invalid SOCKS5 UDP source address",
                )
            })?;
            let len = payload.len();
            buffer.copy_within(size - len..size, 0);
            Ok((
                len,
                SocketAddr::new(source.ip().to_canonical(), source.port()),
            ))
        })
    }
}

impl ProxyAdapter for Socks5Adapter {
    fn name(&self) -> &str {
        &self.name
    }
    fn proxy_type(&self) -> ProxyType {
        ProxyType::Socks5
    }
    fn support_udp(&self) -> bool {
        self.udp
    }
    fn dial_tcp<'a>(
        &'a self,
        metadata: &'a Metadata,
        ctx: &'a DialContext,
    ) -> BoxFuture<'a, io::Result<BoxedStream>> {
        Box::pin(async move {
            let mut stream = self.connect(ctx).await?;
            let target = metadata_to_socks_addr(metadata)?;
            let _bnd =
                client_handshake(&mut stream, &target, CMD_CONNECT, self.user.as_ref()).await?;
            Ok(stream)
        })
    }
    fn dial_datagram<'a>(
        &'a self,
        metadata: &'a Metadata,
        ctx: &'a DialContext,
    ) -> BoxFuture<'a, io::Result<TrackedDatagram>> {
        Box::pin(async move {
            let target = resolve_udp_target(&ctx.resolver, metadata).await?;
            let mut control = self.connect(ctx).await?;
            let bind = client_handshake(
                &mut control,
                &SocksAddr::Ipv4(Ipv4Addr::UNSPECIFIED, 0),
                CMD_UDP_ASSOCIATE,
                self.user.as_ref(),
            )
            .await?;
            let address = self.relay_address(bind, ctx).await?;
            let relay = DatagramRelay::bind(address, ctx).await?;
            Ok(TrackedDatagram {
                socket: Box::new(Socks5Datagram {
                    control: Mutex::new(control),
                    relay,
                }),
                destination: target,
                direct_ip_preference: None,
                chain: crate::adapter::display_chain(self.name()),
                provider_chain: crate::adapter::provider_chain(self.provider_name()),
                remote_destination: self.server.clone(),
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
    fn alive(&self) -> bool {
        self.delays.alive()
    }
}
