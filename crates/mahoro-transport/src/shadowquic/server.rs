use std::collections::HashMap;
use std::future::poll_fn;
use std::io;
use std::net::{IpAddr, SocketAddr, UdpSocket};
use std::sync::{Arc, Mutex, Weak};
use std::time::{Duration, Instant};

use mahoro_tls::jls::JlsServer;
use quinn_jls::congestion::NewRenoConfig;
use quinn_jls::crypto::rustls::{QuicServerConfig, mihomo_quic_provider};
use quinn_jls::udp::Transmit;
use quinn_jls::{
    Endpoint, EndpointConfig, Runtime, ServerConfig, TokioRuntime, TransportConfig, VarInt,
};
use quinn_proto_jls::congestion::ControllerSwitch;
use quinn_proto_jls::{ConnectionId, JlsPacketForwarder, Transmit as ProtoTransmit};
use tokio::sync::mpsc;
use tokio::task::JoinSet;

use super::{BrutalServer, ServerBandwidth, Session};

const MAX_FALLBACK_FLOWS: usize = 256;
const MAX_FALLBACK_FLOWS_PER_IP: usize = 16;
const MAX_VERSION_PROBES: usize = 64;
const FALLBACK_QUEUE: usize = 128;
// A single QUIC datagram must fit even when the configured rate is low.
const MIN_BURST: f64 = 1452.0;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServerOptions {
    pub alpn: Vec<String>,
    pub versions: Vec<u32>,
    pub zero_rtt: bool,
    pub max_idle_time: Duration,
    pub stream_window: u64,
    pub connection_window: u64,
    pub max_datagram_size: u64,
    pub disable_mtu_discovery: bool,
    pub new_reno: bool,
    pub bandwidth: ServerBandwidth,
    pub upstream_sni: String,
    pub rate_limit: u64,
}

#[derive(Clone, Copy, PartialEq, Eq, Hash)]
struct Path {
    remote: SocketAddr,
    local: Option<IpAddr>,
}

#[derive(Clone, Copy, PartialEq, Eq, Hash)]
struct VersionProbe {
    path: Path,
    version: u32,
    source: ConnectionId,
}

#[derive(Default)]
struct ForwardPaths {
    active: HashMap<Path, ForwardPath>,
    probing: HashMap<VersionProbe, ForwardPath>,
}

impl ForwardPaths {
    fn prune(&mut self) {
        self.active.retain(|_, flow| !flow.sender.is_closed());
        self.probing.retain(|_, flow| !flow.sender.is_closed());
    }

    fn can_open(&self, path: Path) -> bool {
        self.active.len() < MAX_FALLBACK_FLOWS
            && !self.active.contains_key(&path)
            && self
                .active
                .keys()
                .filter(|key| key.remote.ip() == path.remote.ip())
                .count()
                < MAX_FALLBACK_FLOWS_PER_IP
    }
}

type Replies = mpsc::Sender<(Path, Vec<u8>)>;

pub struct FallbackFlow {
    pub packets: mpsc::Receiver<Vec<u8>>,
    pub reply: FallbackReply,
}

#[derive(Clone)]
pub struct FallbackReply {
    path: Path,
    sender: Replies,
    limiter: Arc<Mutex<RateLimit>>,
    probe: Option<(VersionProbe, Weak<Mutex<ForwardPaths>>)>,
}

impl FallbackReply {
    pub async fn send(&self, payload: Vec<u8>) -> io::Result<()> {
        let version_negotiation = payload.first().is_some_and(|first| first & 0x80 != 0)
            && payload.get(1..5) == Some(&[0; 4]);
        if !version_negotiation
            && let Some((probe, paths)) = &self.probe
            && let Some(paths) = paths.upgrade()
        {
            let mut paths = paths.lock().expect("JLS upstream paths");
            if let Some(flow) = paths.probing.remove(probe) {
                if !paths.can_open(probe.path) {
                    return Err(io::ErrorKind::ConnectionAborted.into());
                }
                paths.active.insert(probe.path, flow);
            }
        }
        if self
            .limiter
            .lock()
            .expect("JLS reply limiter")
            .allow(payload.len())
        {
            self.sender
                .send((self.path, payload))
                .await
                .map_err(io::Error::other)?;
        }
        Ok(())
    }
}

struct Forwarder {
    paths: Arc<Mutex<ForwardPaths>>,
    incoming: mpsc::Sender<FallbackFlow>,
    replies: Replies,
    rate_limit: u64,
}

struct ForwardPath {
    sender: mpsc::Sender<Vec<u8>>,
    limiter: RateLimit,
}

impl ForwardPath {
    fn enqueue(&mut self, first: &[u8], rest: &[u8]) {
        let size = first.len() + rest.len();
        if self.limiter.allow(size)
            && let Ok(permit) = self.sender.try_reserve()
        {
            let mut packet = Vec::with_capacity(size);
            packet.extend_from_slice(first);
            packet.extend_from_slice(rest);
            permit.send(packet);
        }
    }
}

impl Forwarder {
    fn open<'a>(
        &self,
        path: Path,
        probe: Option<VersionProbe>,
        captured: impl Iterator<Item = &'a [u8]>,
    ) -> Option<ForwardPath> {
        let (sender, packets) = mpsc::channel(FALLBACK_QUEUE);
        for packet in captured {
            if sender.try_send(packet.to_vec()).is_err() {
                break;
            }
        }
        let flow = FallbackFlow {
            packets,
            reply: FallbackReply {
                path,
                sender: self.replies.clone(),
                limiter: Arc::new(Mutex::new(RateLimit::new(self.rate_limit))),
                probe: probe.map(|key| (key, Arc::downgrade(&self.paths))),
            },
        };
        self.incoming.try_send(flow).ok()?;
        Some(ForwardPath {
            sender,
            limiter: RateLimit::new(self.rate_limit),
        })
    }
}

impl JlsPacketForwarder for Forwarder {
    fn start(
        &self,
        remote: SocketAddr,
        local: Option<IpAddr>,
        data: &[u8],
        packets: &[ProtoTransmit],
    ) {
        let mut paths = self.paths.lock().expect("JLS upstream paths");
        paths.prune();
        let path = Path { remote, local };
        if !paths.can_open(path) {
            return;
        }
        // Captured datagrams precede the ongoing rate limit.
        let captured = packets.iter().scan(data, |remaining, packet| {
            let (datagram, rest) = remaining.split_at(packet.size);
            *remaining = rest;
            Some(datagram)
        });
        if let Some(flow) = self.open(path, None, captured) {
            paths.active.insert(path, flow);
        }
    }

    fn probe(
        &self,
        remote: SocketAddr,
        local: Option<IpAddr>,
        version: u32,
        source: ConnectionId,
        data: &[u8],
    ) {
        let mut paths = self.paths.lock().expect("JLS upstream paths");
        paths.prune();
        let path = Path { remote, local };
        if let Some(flow) = paths.active.get_mut(&path) {
            flow.enqueue(data, &[]);
            return;
        }
        let probe = VersionProbe {
            path,
            version,
            source,
        };
        if let Some(flow) = paths.probing.get_mut(&probe) {
            flow.enqueue(data, &[]);
        } else if paths.probing.len() < MAX_VERSION_PROBES
            && let Some(flow) = self.open(path, Some(probe), std::iter::once(data))
        {
            paths.probing.insert(probe, flow);
        }
    }

    fn forward(
        &self,
        remote: SocketAddr,
        local: Option<IpAddr>,
        first: &[u8],
        rest: &[u8],
    ) -> bool {
        let mut paths = self.paths.lock().expect("JLS upstream paths");
        let Some(flow) = paths.active.get_mut(&Path { remote, local }) else {
            return false;
        };
        if flow.sender.is_closed() {
            return false;
        }
        flow.enqueue(first, rest);
        true
    }
}

struct RateLimit {
    bytes_per_second: f64,
    burst: f64,
    available: f64,
    updated: Instant,
}

impl RateLimit {
    fn new(bits_per_second: u64) -> Self {
        let bytes_per_second = bits_per_second as f64 / 8.0;
        let burst = (bytes_per_second * 0.01).max(MIN_BURST);
        Self {
            bytes_per_second,
            burst,
            available: burst,
            updated: Instant::now(),
        }
    }

    fn allow(&mut self, size: usize) -> bool {
        if self.bytes_per_second == 0.0 {
            return true;
        }
        let elapsed = self.updated.elapsed().as_secs_f64();
        self.updated = Instant::now();
        self.available = (self.available + elapsed * self.bytes_per_second).min(self.burst);
        if self.available < size as f64 {
            return false;
        }
        self.available -= size as f64;
        true
    }
}

/// A listening ShadowQUIC endpoint and its upstream packet writer.
pub struct Server {
    endpoint: Endpoint,
    config: Arc<ServerConfig>,
    bandwidth: ServerBandwidth,
    zero_rtt: bool,
    _replies: JoinSet<()>,
}

pub struct Incoming {
    inner: quinn_jls::Incoming,
    config: Arc<ServerConfig>,
    bandwidth: ServerBandwidth,
    zero_rtt: bool,
}

impl Server {
    pub fn bind(
        socket: UdpSocket,
        options: &ServerOptions,
        users: &[(String, String)],
    ) -> io::Result<(Self, mpsc::Receiver<FallbackFlow>)> {
        let mut tls = JlsServer::tls_config_with_provider(
            &options.upstream_sni,
            users,
            &options.alpn,
            mihomo_quic_provider(),
        )?;
        if options.zero_rtt {
            tls.max_early_data_size = u32::MAX;
        }
        let mut crypto = QuicServerConfig::try_from(tls).map_err(io::Error::other)?;
        if options.zero_rtt && options.versions.len() > 1 {
            crypto = crypto.with_separate_v2_sessions(256);
        }
        let mut transport = TransportConfig::default();
        let max_streams = u32::MAX.into();
        transport
            .max_idle_timeout(Some(
                options.max_idle_time.try_into().map_err(io::Error::other)?,
            ))
            .max_concurrent_bidi_streams(max_streams)
            .max_concurrent_uni_streams(max_streams)
            .stream_receive_window(
                VarInt::from_u64(options.stream_window).map_err(io::Error::other)?,
            )
            .receive_window(VarInt::from_u64(options.connection_window).map_err(io::Error::other)?)
            .max_datagram_frame_size(
                VarInt::from_u64(options.max_datagram_size).map_err(io::Error::other)?,
            );
        if options.disable_mtu_discovery {
            transport.mtu_discovery_config(None);
        }
        if options.new_reno {
            transport.congestion_controller_factory(Arc::new(NewRenoConfig::default()));
        }
        let mut server = ServerConfig::with_crypto(Arc::new(crypto));
        server.transport_config(Arc::new(transport));

        let (incoming, flows) = mpsc::channel(MAX_FALLBACK_FLOWS);
        let (replies, mut outgoing) = mpsc::channel::<(Path, Vec<u8>)>(FALLBACK_QUEUE);
        let forwarder = Arc::new(Forwarder {
            incoming,
            replies,
            rate_limit: options.rate_limit,
            paths: Arc::default(),
        });
        let mut config = EndpointConfig::default();
        config
            .supported_versions(options.versions.clone())
            .jls_packet_forwarder(forwarder);
        let runtime = Arc::new(TokioRuntime);
        let socket = runtime.wrap_udp_socket(socket)?;
        let mut sender = socket.create_sender();
        let endpoint =
            Endpoint::new_with_abstract_socket(config, Some(server.clone()), socket, runtime)?;
        let mut replies = JoinSet::new();
        replies.spawn(async move {
            while let Some((path, payload)) = outgoing.recv().await {
                let transmit = Transmit {
                    destination: path.remote,
                    src_ip: path.local,
                    ecn: None,
                    contents: &payload,
                    segment_size: None,
                };
                let _ = poll_fn(|cx| sender.as_mut().poll_send(&transmit, cx)).await;
            }
        });
        Ok((
            Self {
                endpoint,
                config: Arc::new(server),
                bandwidth: options.bandwidth,
                zero_rtt: options.zero_rtt,
                _replies: replies,
            },
            flows,
        ))
    }

    pub async fn accept(&self) -> Option<Incoming> {
        Some(Incoming {
            inner: self.endpoint.accept().await?,
            config: self.config.clone(),
            bandwidth: self.bandwidth,
            zero_rtt: self.zero_rtt,
        })
    }

    pub async fn close(&self) {
        self.endpoint.close(0u32.into(), b"listener closed");
        self.endpoint.wait_idle().await;
    }
}

impl Incoming {
    pub async fn authenticate(self) -> Option<(Arc<Session>, String)> {
        let control = ControllerSwitch::default();
        let mut config = self.config.as_ref().clone();
        let mut transport = config.transport.as_ref().clone();
        transport.congestion_controller_switch(control.clone());
        config.transport_config(Arc::new(transport));
        let connecting = self.inner.accept_with(Arc::new(config)).ok()?;
        let connection = if self.zero_rtt {
            match connecting.into_0rtt() {
                Ok(connection) => {
                    // The TLS backend consumes the stateful ticket and verifies its binder
                    // before installing early keys. Wait if JLS has not classified the peer yet.
                    if connection.jls_chosen_user().is_none() {
                        connection.authenticated().await.ok()?;
                    }
                    connection
                }
                Err(connecting) => connecting.await.ok()?,
            }
        } else {
            connecting.await.ok()?
        };
        let Some(user) = connection.jls_chosen_user() else {
            connection.close(0u32.into(), b"JLS authentication failed");
            return None;
        };
        let mut session = Session::new(None, connection);
        session.brutal = Some(BrutalServer {
            bandwidth: self.bandwidth,
            control,
        });
        Some((Arc::new(session), user))
    }
}

impl Drop for Server {
    fn drop(&mut self) {
        self.endpoint.close(0u32.into(), b"listener closed");
    }
}
