use std::collections::HashMap;
use std::future::poll_fn;
use std::io;
use std::net::{IpAddr, SocketAddr, UdpSocket};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use mahoro_tls::jls::JlsServer;
use quinn_jls::congestion::NewRenoConfig;
use quinn_jls::crypto::rustls::QuicServerConfig;
use quinn_jls::udp::Transmit;
use quinn_jls::{
    Endpoint, EndpointConfig, Runtime, ServerConfig, TokioRuntime, TransportConfig, VarInt,
};
use quinn_proto_jls::{JlsPacketForwarder, Transmit as ProtoTransmit};
use tokio::sync::mpsc;
use tokio::task::JoinSet;

use super::Session;

const MAX_FALLBACK_FLOWS: usize = 256;
const MAX_FALLBACK_FLOWS_PER_IP: usize = 16;
const FALLBACK_QUEUE: usize = 128;
// A single QUIC datagram must fit even when the configured rate is low.
const MIN_BURST: f64 = 1452.0;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServerOptions {
    pub alpn: Vec<String>,
    pub version: u32,
    pub max_idle_time: Duration,
    pub stream_window: u64,
    pub connection_window: u64,
    pub max_datagram_size: u64,
    pub disable_mtu_discovery: bool,
    pub new_reno: bool,
    pub upstream_sni: String,
    pub rate_limit: u64,
}

#[derive(Clone, Copy, PartialEq, Eq, Hash)]
struct Path {
    remote: SocketAddr,
    local: Option<IpAddr>,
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
}

impl FallbackReply {
    pub async fn send(&self, payload: Vec<u8>) -> io::Result<()> {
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
    flows: Mutex<HashMap<Path, ForwardPath>>,
    incoming: mpsc::Sender<FallbackFlow>,
    replies: Replies,
    rate_limit: u64,
}

struct ForwardPath {
    sender: mpsc::Sender<Vec<u8>>,
    limiter: RateLimit,
}

impl JlsPacketForwarder for Forwarder {
    fn start(
        &self,
        remote: SocketAddr,
        local: Option<IpAddr>,
        data: &[u8],
        packets: &[ProtoTransmit],
    ) {
        let mut flows = self.flows.lock().expect("JLS upstream paths");
        flows.retain(|_, flow| !flow.sender.is_closed());
        let path = Path { remote, local };
        if flows.contains_key(&path)
            || flows.len() >= MAX_FALLBACK_FLOWS
            || flows
                .keys()
                .filter(|path| path.remote.ip() == remote.ip())
                .count()
                >= MAX_FALLBACK_FLOWS_PER_IP
        {
            return;
        }
        let (sender, receiver) = mpsc::channel(FALLBACK_QUEUE);
        let mut offset = 0;
        for packet in packets {
            let end = offset + packet.size;
            // Captured datagrams precede the ongoing rate limit.
            if sender.try_send(data[offset..end].to_vec()).is_err() {
                break;
            }
            offset = end;
        }
        let flow = FallbackFlow {
            packets: receiver,
            reply: FallbackReply {
                path,
                sender: self.replies.clone(),
                limiter: Arc::new(Mutex::new(RateLimit::new(self.rate_limit))),
            },
        };
        if self.incoming.try_send(flow).is_ok() {
            flows.insert(
                path,
                ForwardPath {
                    sender,
                    limiter: RateLimit::new(self.rate_limit),
                },
            );
        }
    }

    fn forward(
        &self,
        remote: SocketAddr,
        local: Option<IpAddr>,
        first: &[u8],
        rest: &[u8],
    ) -> bool {
        let mut flows = self.flows.lock().expect("JLS upstream paths");
        let Some(flow) = flows.get_mut(&Path { remote, local }) else {
            return false;
        };
        if flow.sender.is_closed() {
            return false;
        }
        let size = first.len() + rest.len();
        if flow.limiter.allow(size)
            && let Ok(permit) = flow.sender.try_reserve()
        {
            let mut packet = Vec::with_capacity(size);
            packet.extend_from_slice(first);
            packet.extend_from_slice(rest);
            permit.send(packet);
        }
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
    _replies: JoinSet<()>,
}

impl Server {
    pub fn bind(
        socket: UdpSocket,
        options: &ServerOptions,
        users: &[(String, String)],
    ) -> io::Result<(Self, mpsc::Receiver<FallbackFlow>)> {
        let tls = JlsServer::tls_config(&options.upstream_sni, users, &options.alpn)?;
        let crypto = QuicServerConfig::try_from(tls).map_err(io::Error::other)?;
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
            flows: Mutex::default(),
        });
        let mut config = EndpointConfig::default();
        config
            .supported_versions(vec![options.version])
            .jls_packet_forwarder(forwarder);
        let runtime = Arc::new(TokioRuntime);
        let socket = runtime.wrap_udp_socket(socket)?;
        let mut sender = socket.create_sender();
        let endpoint = Endpoint::new_with_abstract_socket(config, Some(server), socket, runtime)?;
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
                _replies: replies,
            },
            flows,
        ))
    }

    pub async fn accept(&self) -> Option<quinn_jls::Incoming> {
        self.endpoint.accept().await
    }

    pub async fn authenticate(incoming: quinn_jls::Incoming) -> Option<(Arc<Session>, String)> {
        let connection = incoming.await.ok()?;
        let Some(user) = connection.jls_chosen_user() else {
            connection.close(0u32.into(), b"JLS authentication failed");
            return None;
        };
        Some((Arc::new(Session::new(None, connection)), user))
    }

    pub async fn close(&self) {
        self.endpoint.close(0u32.into(), b"listener closed");
        self.endpoint.wait_idle().await;
    }
}

impl Drop for Server {
    fn drop(&mut self) {
        self.endpoint.close(0u32.into(), b"listener closed");
    }
}
