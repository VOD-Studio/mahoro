//! Authenticated TCP and UDP sessions accepted by a named Trojan listener.

use std::collections::HashMap;
use std::future::Future;
use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;

use mahoro_common::metadata::{InboundType, Metadata, Network};
use mahoro_core::tunnel::Tunnel;
use mahoro_core::udp::{UDP_QUEUE_CAPACITY, UdpPacket, UdpSessionLifetime};
use mahoro_transport::grpc::{H2_PREFACE, serve_grpc};
use mahoro_transport::packet_stream::{PacketMode, UdpReader};
use mahoro_transport::sing_mux::{self, MuxOptions, MuxStream, ReplyStream, StreamRequest};
use mahoro_transport::smux;
use mahoro_transport::socks5::SocksAddr;
use mahoro_transport::trojan::{
    self, CMD_MUX, CMD_TCP, CMD_UDP, KEY_LEN, MAX_PACKET_LEN, TrojanCipher, TrojanEncryption,
    TrojanStream, TrojanUdpReader,
};
use mahoro_transport::uot::UotVersion;
use mahoro_transport::v2ray_mux::server as vmess_mux;
use mahoro_transport::ws::WsStream;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::sync::mpsc;

pub use crate::ProxyConnection as TrojanConnection;
use crate::brutal::Carrier;
use crate::socks::socks_addr_to_metadata;
use crate::{PrefixedStream, ProxyConnection, ProxyRoute, web_upgrade};

pub struct TrojanHttpOptions<'a> {
    pub websocket_path: &'a str,
    pub grpc_service: &'a str,
}

#[derive(Clone)]
struct MuxContext {
    options: MuxOptions,
    carrier: Carrier,
}

impl MuxContext {
    fn nested(self, carrier: Carrier) -> Self {
        Self { carrier, ..self }
    }
}

pub async fn handle_trojan_http<IO>(
    mut stream: IO,
    connection: TrojanConnection,
    route: ProxyRoute<'_>,
    auth: Arc<TrojanUsers>,
    tunnel: Arc<Tunnel>,
    options: TrojanHttpOptions<'_>,
) -> io::Result<()>
where
    IO: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let (h2, prefix) = if options.websocket_path.is_empty() {
        (true, Vec::new())
    } else if options.grpc_service.is_empty() {
        (false, Vec::new())
    } else {
        tokio::time::timeout(Duration::from_secs(30), peek_protocol(&mut stream)).await??
    };
    let stream = PrefixedStream::new(prefix, stream);
    if h2 {
        return handle_trojan_grpc(
            stream,
            connection,
            route,
            auth,
            tunnel,
            options.grpc_service,
        )
        .await;
    }
    let Some(upgrade) = web_upgrade::serve(stream, options.websocket_path).await? else {
        return Ok(());
    };
    if upgrade.framed {
        let mut framed = WsStream::new(upgrade.stream, false).with_close_on_shutdown();
        let stream = PrefixedStream::new(upgrade.early_data, &mut framed);
        let result = handle_trojan_route(stream, connection, route, &auth, tunnel).await;
        let _ = tokio::time::timeout(Duration::from_secs(5), framed.shutdown()).await;
        result
    } else {
        let stream = PrefixedStream::new(upgrade.early_data, upgrade.stream);
        handle_trojan_route(stream, connection, route, &auth, tunnel).await
    }
}

async fn peek_protocol(io: &mut (impl AsyncRead + Unpin)) -> io::Result<(bool, Vec<u8>)> {
    let mut prefix = [0; H2_PREFACE.len()];
    let mut count = 0;
    while count < prefix.len() {
        let read = io.read(&mut prefix[count..]).await?;
        if read == 0 {
            return Err(io::ErrorKind::UnexpectedEof.into());
        }
        count += read;
        if !H2_PREFACE.starts_with(&prefix[..count]) {
            return Ok((false, prefix[..count].to_vec()));
        }
    }
    Ok((true, prefix.to_vec()))
}

async fn handle_trojan_grpc<IO>(
    stream: IO,
    mut connection: TrojanConnection,
    route: ProxyRoute<'_>,
    auth: Arc<TrojanUsers>,
    tunnel: Arc<Tunnel>,
    service: &str,
) -> io::Result<()>
where
    IO: AsyncRead + AsyncWrite + Unpin + Send,
{
    let name: Arc<str> = Arc::from(route.name);
    let rule: Arc<str> = Arc::from(route.rule);
    let proxy: Arc<str> = Arc::from(route.proxy);
    connection.brutal = Carrier::nested("*gun.h2ConnWrapper", "*gun.Conn");
    serve_grpc(stream, service, move |stream| {
        let (name, rule, proxy) = (name.clone(), rule.clone(), proxy.clone());
        let (auth, tunnel) = (auth.clone(), tunnel.clone());
        let connection = connection.clone();
        async move {
            let route = ProxyRoute {
                name: &name,
                rule: &rule,
                proxy: &proxy,
            };
            let _ = handle_trojan_route(stream, connection, route, &auth, tunnel).await;
        }
    })
    .await
}

/// Each listener authenticates by password and records the associated username.
pub struct TrojanUsers {
    users: HashMap<[u8; KEY_LEN], String>,
    cipher: Option<TrojanCipher>,
    mux: MuxOptions,
}

impl TrojanUsers {
    pub fn new(users: &[(String, String)]) -> Self {
        Self {
            users: users
                .iter()
                .map(|(name, password)| (trojan::key_from_password(password), name.clone()))
                .collect(),
            cipher: None,
            mux: MuxOptions::default(),
        }
    }

    pub fn with_shadowsocks(mut self, method: &str, password: &str) -> Result<Self, String> {
        self.cipher = Some(TrojanCipher::new(method, password)?);
        Ok(self)
    }

    pub fn with_mux(mut self, options: MuxOptions) -> Self {
        self.mux = options;
        self
    }
}

pub async fn handle_trojan_route<IO>(
    stream: IO,
    connection: TrojanConnection,
    route: ProxyRoute<'_>,
    auth: &TrojanUsers,
    tunnel: Arc<Tunnel>,
) -> io::Result<()>
where
    IO: AsyncRead + AsyncWrite + Unpin + Send,
{
    let mut stream = match &auth.cipher {
        Some(cipher) => cipher.wrap(stream),
        None => TrojanStream::plain(stream),
    };
    let mut key = [0; KEY_LEN];
    stream.read_exact(&mut key).await?;
    let name = auth.users.get(&key).ok_or_else(|| {
        io::Error::new(io::ErrorKind::PermissionDenied, "invalid Trojan password")
    })?;
    // The reference listener consumes both delimiters without comparing their values.
    let _delimiter = stream.read_u16().await?;
    let (command, address) = read_request(&mut stream, false).await?;
    let mut metadata = socks_addr_to_metadata(
        &address,
        InboundType::Trojan,
        connection.peer,
        connection.local,
        route.name,
        name.clone(),
    );
    metadata.special_rules = route.rule.to_owned();
    metadata.special_proxy = route.proxy.to_owned();
    let carrier = match auth.cipher.as_ref().and_then(TrojanCipher::encryption) {
        None => connection.brutal,
        Some(TrojanEncryption::Aead) => Carrier::nested("*shadowaead.Conn", "*shadowaead.Conn"),
        Some(TrojanEncryption::Legacy) => {
            Carrier::nested("*shadowstream.Conn", "*shadowstream.Conn")
        }
    };
    let mux = MuxContext {
        options: auth.mux,
        carrier,
    };
    if command == CMD_MUX {
        let mux = mux.nested(Carrier::nested("*smux.Stream", "*smux.Stream"));
        return smux::serve(stream, move |mut child| {
            let mut metadata = metadata.clone();
            let tunnel = tunnel.clone();
            let mux = mux.clone();
            async move {
                let Ok((command, target)) = read_request(&mut child, true).await else {
                    return;
                };
                set_target(&mut metadata, target);
                let _ = relay_request(child, metadata, command, mux, tunnel).await;
            }
        })
        .await;
    }
    relay_request(stream, metadata, command, mux, tunnel).await
}

fn set_target(metadata: &mut Metadata, target: SocksAddr) {
    metadata.dst_ip = target
        .to_socket_addr()
        .map(|address| address.ip().to_canonical());
    metadata.dst_port = target.port();
    metadata.host = match target {
        SocksAddr::Domain(host, _) => host,
        _ => String::new(),
    };
}

async fn read_request(
    stream: &mut (impl AsyncRead + Unpin),
    multiplexed: bool,
) -> io::Result<(u8, SocksAddr)> {
    let command = stream.read_u8().await?;
    if !(matches!(command, CMD_TCP | CMD_UDP) || command == CMD_MUX && !multiplexed) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("unsupported Trojan command {command}"),
        ));
    }
    let address = SocksAddr::read_async(stream).await?;
    if !multiplexed {
        let _delimiter = stream.read_u16().await?;
    }
    Ok((command, address))
}

async fn relay_request<IO>(
    mut stream: IO,
    mut metadata: Metadata,
    command: u8,
    mux: MuxContext,
    tunnel: Arc<Tunnel>,
) -> io::Result<()>
where
    IO: AsyncRead + AsyncWrite + Unpin + Send,
{
    if command == CMD_TCP {
        relay_tcp(&mut stream, metadata, mux, tunnel).await
    } else {
        metadata.network = Network::Udp;
        metadata.host.clear();
        relay_datagrams(stream, metadata, tunnel, DatagramFormat::Trojan).await
    }
}

fn relay_tcp<'a>(
    stream: &'a mut (dyn MuxStream + 'a),
    metadata: Metadata,
    mux: MuxContext,
    tunnel: Arc<Tunnel>,
) -> Pin<Box<dyn Future<Output = io::Result<()>> + Send + 'a>> {
    Box::pin(async move {
        if let Some(version) = UotVersion::for_destination(&metadata.host) {
            return relay_uot(stream, metadata, version, tunnel).await;
        }
        if metadata.host == sing_mux::DESTINATION {
            return sing_mux::serve(stream, mux.options.padding, move |child, session| {
                let mut metadata = metadata.clone();
                if session.protocol == sing_mux::Protocol::H2Mux {
                    // Reference HTTP body streams do not have a local socket address.
                    metadata.in_ip = None;
                    metadata.in_port = 0;
                }
                relay_mux_child(child, metadata, mux.clone(), session, tunnel.clone())
            })
            .await;
        }
        if metadata.host == vmess_mux::DESTINATION {
            return relay_vmess_mux(stream, metadata, mux.options, tunnel).await;
        }
        tunnel.handle_tcp(stream, metadata).await
    })
}

pub(crate) async fn relay_vmess_mux<IO>(
    stream: IO,
    metadata: Metadata,
    options: MuxOptions,
    tunnel: Arc<Tunnel>,
) -> io::Result<()>
where
    IO: AsyncRead + AsyncWrite + Unpin + Send,
{
    let mux = MuxContext {
        options,
        carrier: Carrier::nested("*vmess.serverMuxConn", "*vmess.serverMuxConn"),
    };
    vmess_mux::serve(stream, move |child| {
        relay_vmess_child(child, metadata.clone(), mux.clone(), tunnel.clone())
    })
    .await
}

pub(crate) async fn relay_fixed_udp<IO>(
    stream: IO,
    mut metadata: Metadata,
    target: SocksAddr,
    tunnel: Arc<Tunnel>,
) -> io::Result<()>
where
    IO: AsyncRead + AsyncWrite + Unpin + Send,
{
    metadata.network = Network::Udp;
    let mode = DatagramFormat::Framed(PacketMode::fixed(target));
    relay_datagrams(stream, metadata, tunnel, mode).await
}

pub(crate) async fn relay_sing_tcp(
    stream: &mut dyn MuxStream,
    metadata: Metadata,
    options: MuxOptions,
    connection: ProxyConnection,
    tunnel: Arc<Tunnel>,
) -> io::Result<()> {
    let mux = MuxContext {
        options,
        carrier: connection.brutal,
    };
    relay_tcp(stream, metadata, mux, tunnel).await
}

async fn relay_mux_child<IO>(
    mut stream: IO,
    mut metadata: Metadata,
    mux: MuxContext,
    session: sing_mux::Session,
    tunnel: Arc<Tunnel>,
) where
    IO: AsyncRead + AsyncWrite + Unpin + Send,
{
    let Ok(request) = StreamRequest::read(&mut stream).await else {
        return;
    };
    let mut stream = ReplyStream::new(stream);
    let _ = match request {
        StreamRequest::Tcp(target) => {
            set_target(&mut metadata, target);
            if metadata.host == sing_mux::BRUTAL_EXCHANGE {
                sing_mux::exchange_brutal(&mut stream, mux.options.brutal, |rate| {
                    mux.carrier.configure(rate, session.padded)
                })
                .await
            } else {
                let top = match session.protocol {
                    sing_mux::Protocol::Smux => "*smux.Stream",
                    sing_mux::Protocol::Yamux => "*yamux.Stream",
                    sing_mux::Protocol::H2Mux => "*mux.httpConn",
                };
                let mux = mux.nested(Carrier::nested("*mux.serverConn", top));
                relay_tcp(&mut stream, metadata, mux, tunnel).await
            }
        }
        StreamRequest::Udp(mode) => {
            metadata.network = Network::Udp;
            relay_datagrams(&mut stream, metadata, tunnel, DatagramFormat::Framed(mode)).await
        }
    };
    let _ = stream.shutdown().await;
}

async fn relay_vmess_child(
    child: vmess_mux::Child,
    mut metadata: Metadata,
    mux: MuxContext,
    tunnel: Arc<Tunnel>,
) {
    metadata.in_ip = None;
    metadata.in_port = 0;
    let _ = match child {
        vmess_mux::Child::Tcp(mut stream, target) => {
            set_target(&mut metadata, target);
            relay_tcp(&mut stream, metadata, mux, tunnel).await
        }
        vmess_mux::Child::Udp(reader, writer) => {
            metadata.network = Network::Udp;
            let (replies, mut received) =
                mpsc::channel::<(SocketAddr, Vec<u8>)>(UDP_QUEUE_CAPACITY);
            let send = async {
                while let Some((source, payload)) = received.recv().await {
                    writer.send(source, payload).await?;
                }
                Ok(())
            };
            tokio::select! {
                result = send => result,
                result = route_datagrams(reader, metadata, tunnel, replies) => result,
            }
        }
    };
}

async fn relay_uot<IO>(
    mut stream: IO,
    mut metadata: Metadata,
    version: UotVersion,
    tunnel: Arc<Tunnel>,
) -> io::Result<()>
where
    IO: AsyncRead + AsyncWrite + Unpin + Send,
{
    let mode = version.accept(&mut stream).await?;
    metadata.network = Network::Udp;
    relay_datagrams(stream, metadata, tunnel, DatagramFormat::Framed(mode)).await
}

enum DatagramFormat {
    Trojan,
    Framed(PacketMode),
}

enum DatagramReader<'a, IO> {
    Trojan(TrojanUdpReader<IO>),
    Framed(UdpReader<'a, IO>),
}

impl<IO: AsyncRead + Unpin> DatagramReader<'_, IO> {
    async fn read(&mut self, buffer: &mut [u8]) -> io::Result<(usize, SocksAddr)> {
        match self {
            Self::Trojan(reader) => reader
                .recv_from(buffer)
                .await
                .map(|(size, address)| (size, SocksAddr::from_socket_addr(address))),
            Self::Framed(reader) => reader.read(buffer).await,
        }
    }
}

pub(crate) trait DatagramInput: Send {
    fn can_reply(&self) -> bool;
    fn receive(&mut self) -> impl Future<Output = io::Result<(SocksAddr, Vec<u8>)>> + Send;
}

struct FramedInput<'a, IO> {
    reader: DatagramReader<'a, IO>,
    buffer: Vec<u8>,
}

impl<IO: AsyncRead + Unpin + Send> DatagramInput for FramedInput<'_, IO> {
    fn can_reply(&self) -> bool {
        match &self.reader {
            DatagramReader::Trojan(_) => true,
            DatagramReader::Framed(reader) => reader.can_reply(),
        }
    }

    async fn receive(&mut self) -> io::Result<(SocksAddr, Vec<u8>)> {
        let (length, target) = self.reader.read(&mut self.buffer).await?;
        Ok((target, self.buffer[..length].to_vec()))
    }
}

impl DatagramInput for vmess_mux::UdpReceiver {
    fn can_reply(&self) -> bool {
        self.can_reply()
    }

    async fn receive(&mut self) -> io::Result<(SocksAddr, Vec<u8>)> {
        self.recv().await
    }
}

async fn relay_datagrams<IO>(
    stream: IO,
    metadata: Metadata,
    tunnel: Arc<Tunnel>,
    format: DatagramFormat,
) -> io::Result<()>
where
    IO: AsyncRead + AsyncWrite + Unpin + Send,
{
    let (reader, mut writer) = tokio::io::split(stream);
    let (reader, max_payload) = match &format {
        DatagramFormat::Trojan => (
            DatagramReader::Trojan(TrojanUdpReader::new(reader)),
            MAX_PACKET_LEN,
        ),
        DatagramFormat::Framed(mode) => (
            DatagramReader::Framed(mode.reader(reader)),
            usize::from(u16::MAX),
        ),
    };
    let input = FramedInput {
        reader,
        buffer: vec![0; max_payload],
    };
    let (replies, mut received) = mpsc::channel::<(SocketAddr, Vec<u8>)>(UDP_QUEUE_CAPACITY);
    let send = async {
        while let Some((source, payload)) = received.recv().await {
            let target = SocksAddr::from_socket_addr(source);
            match &format {
                DatagramFormat::Trojan => {
                    trojan::write_udp_packet(&mut writer, &target, &payload).await?;
                }
                DatagramFormat::Framed(mode) => mode.write(&mut writer, &target, &payload).await?,
            }
            writer.flush().await?;
        }
        Ok(())
    };
    tokio::select! {
        result = send => result,
        result = route_datagrams(input, metadata, tunnel, replies) => result,
    }
}

pub(crate) async fn route_datagrams(
    mut reader: impl DatagramInput,
    metadata: Metadata,
    tunnel: Arc<Tunnel>,
    replies: mpsc::Sender<(SocketAddr, Vec<u8>)>,
) -> io::Result<()> {
    let can_reply = reader.can_reply();
    let mut receive = async || {
        loop {
            let (target, payload) = reader.receive().await?;
            if tunnel.accepts_udp_target(&target) {
                return Ok::<_, io::Error>(UdpPacket {
                    target,
                    payload,
                    resolver: tunnel.resolver().clone(),
                    reply: (),
                });
            }
        }
    };
    let mut pending = None;
    loop {
        let first = match pending.take() {
            Some(first) => first,
            None => receive().await?,
        };
        let mut session_metadata = metadata.clone();
        set_target(&mut session_metadata, first.target.clone());
        let (sender, packets) = mpsc::channel(UDP_QUEUE_CAPACITY);
        let upload = async {
            loop {
                let packet = receive().await?;
                if let Err(mpsc::error::TrySendError::Closed(packet)) = sender.try_send(packet) {
                    return Ok::<_, io::Error>(packet);
                }
            }
        };
        let mut relay = tokio::spawn({
            let tunnel = tunnel.clone();
            let replies = replies.clone();
            async move {
                tunnel
                    .handle_udp(
                        session_metadata,
                        first,
                        packets,
                        UdpSessionLifetime::IdleTimeout,
                        |(), source, payload| {
                            let replies = &replies;
                            async move {
                                if !can_reply {
                                    return Err(io::Error::new(
                                        io::ErrorKind::InvalidData,
                                        "packetaddr has no outer reply address",
                                    ));
                                }
                                replies
                                    .send((source, payload))
                                    .await
                                    .map_err(io::Error::other)
                            }
                        },
                    )
                    .await
            }
        });
        // Closing the ingress drops its sender; the route then expires independently.
        // Closing the route first leaves the stream ready for its next datagram.
        tokio::select! {
            biased;
            _ = &mut relay => {}
            packet = upload => pending = Some(packet?),
        }
    }
}
