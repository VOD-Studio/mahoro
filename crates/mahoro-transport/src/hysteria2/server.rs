use std::collections::HashMap;
use std::future::Future;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::num::NonZeroU64;
use std::pin::Pin;
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use bytes::{Buf, Bytes};
use h3::server::RequestStream;
use http::{Method, Request as HttpRequest, Response, StatusCode};
use http_body_util::{BodyExt, Full, combinators::UnsyncBoxBody};
use quinn_jls::congestion::{BbrProfile, BrutalConfig, ControllerSwitch, MetaBbrV2Config};
use quinn_jls::crypto::ServerConfig as CryptoConfig;
use quinn_jls::{
    AsyncUdpSocket, Connection, Endpoint, EndpointConfig, Runtime, ServerConfig, TokioRuntime,
    TransportConfig,
};
use tokio::net::UdpSocket;
use tokio::sync::{mpsc, oneshot};
use tokio::task::JoinSet;

use crate::hysteria::udp::{ObfuscatedSocket, PacketCodec};
use crate::quic_socket;
use crate::socks5::SocksAddr;

use super::Obfuscation;
use super::client::padding;
use super::datagrams::{ServerAssociation, receive_server};
use super::http3::{Bidi, Http3Connection, Receive, Transmit};
use super::realm::RealmSocket;
use super::tcp::{self, ServerStream};

pub struct ServerOptions {
    pub transport: TransportConfig,
    pub obfuscation: Option<Obfuscation>,
    pub send_bps: u64,
    pub receive_bps: u64,
    pub ignore_client_bandwidth: bool,
    pub congestion_window: i64,
    pub bbr_profile: BbrProfile,
    pub udp: Option<UdpOptions>,
    pub masquerade: Option<MasqueradeHandler>,
}

pub type MasqueradeBody = UnsyncBoxBody<Bytes, io::Error>;
pub type MasqueradeResponse = Pin<Box<dyn Future<Output = Response<MasqueradeBody>> + Send>>;
pub type MasqueradeHandler =
    Arc<dyn Fn(HttpRequest<MasqueradeBody>) -> MasqueradeResponse + Send + Sync>;

#[derive(Clone, Copy)]
pub struct UdpOptions {
    pub mtu: usize,
    pub idle_timeout: Duration,
}

pub struct Server {
    endpoint: Endpoint,
    socket_released: oneshot::Receiver<()>,
    options: Arc<Policy>,
    config: Arc<ServerConfig>,
}

struct Policy {
    users: HashMap<Vec<u8>, Arc<str>>,
    send_bps: u64,
    receive_bps: u64,
    ignore_client_bandwidth: bool,
    bbr: MetaBbrV2Config,
    udp: Option<UdpOptions>,
    masquerade: Option<MasqueradeHandler>,
}

pub struct Incoming {
    offer: quinn_jls::Incoming,
    options: Arc<Policy>,
    config: Arc<ServerConfig>,
}

pub struct TcpRequest {
    pub peer: SocketAddr,
    pub local_ip: Option<IpAddr>,
    pub user: Arc<str>,
    pub target: SocksAddr,
    pub stream: ServerStream,
}

pub struct UdpRequest {
    pub peer: SocketAddr,
    pub local_ip: Option<IpAddr>,
    pub user: Arc<str>,
    pub association: ServerAssociation,
}

pub enum Request {
    Tcp(TcpRequest),
    Udp(UdpRequest),
}

impl Server {
    pub fn bind(
        socket: UdpSocket,
        tls: Arc<dyn CryptoConfig>,
        options: ServerOptions,
        users: &[(String, String)],
    ) -> io::Result<Self> {
        let socket = match packet_codec(&options)? {
            Some(codec) => Box::new(ObfuscatedSocket::new(socket, codec)),
            None => TokioRuntime.wrap_udp_socket(socket.into_std()?)?,
        };
        Self::with_socket(socket, tls, options, users)
    }

    pub fn bind_realm(
        socket: UdpSocket,
        tls: Arc<dyn CryptoConfig>,
        options: ServerOptions,
        users: &[(String, String)],
    ) -> io::Result<(Self, RealmSocket)> {
        let realm = RealmSocket::new(socket)?;
        let socket = Box::new(ObfuscatedSocket::with_realm(
            &realm,
            packet_codec(&options)?,
        ));
        let server = Self::with_socket(socket, tls, options, users)?;
        Ok((server, realm))
    }

    fn with_socket(
        socket: Box<dyn AsyncUdpSocket>,
        tls: Arc<dyn CryptoConfig>,
        options: ServerOptions,
        users: &[(String, String)],
    ) -> io::Result<Self> {
        let mut config = ServerConfig::with_crypto(tls);
        let mut transport = options.transport;
        if options.udp.is_none() {
            transport.datagram_receive_buffer_size(None);
        }
        config.transport_config(Arc::new(transport));
        let config = Arc::new(config);

        let (socket, socket_released) = quic_socket::track_release(socket);
        let endpoint = Endpoint::new_with_abstract_socket(
            EndpointConfig::default(),
            Some((*config).clone()),
            socket,
            Arc::new(TokioRuntime),
        )?;
        Ok(Self {
            endpoint,
            socket_released,
            options: Arc::new(Policy {
                users: users
                    .iter()
                    .map(|(user, password)| {
                        (password.as_bytes().to_vec(), Arc::from(user.as_str()))
                    })
                    .collect(),
                send_bps: options.send_bps,
                receive_bps: options.receive_bps,
                ignore_client_bandwidth: options.ignore_client_bandwidth,
                bbr: MetaBbrV2Config::new(options.congestion_window, options.bbr_profile),
                udp: options.udp,
                masquerade: options.masquerade,
            }),
            config,
        })
    }

    pub fn local_addr(&self) -> io::Result<SocketAddr> {
        self.endpoint.local_addr()
    }

    pub async fn accept(&self) -> Option<Incoming> {
        Some(Incoming {
            offer: self.endpoint.accept().await?,
            options: self.options.clone(),
            config: self.config.clone(),
        })
    }

    pub async fn close(&self) {
        self.endpoint.close(0u32.into(), b"");
        self.endpoint.wait_idle().await;
    }

    /// Closes the listener and waits for the QUIC driver to release its UDP handles.
    pub async fn close_and_release(self) {
        self.close().await;
        drop(self.endpoint);
        let _ = self.socket_released.await;
    }
}

fn packet_codec(options: &ServerOptions) -> io::Result<Option<PacketCodec>> {
    options
        .obfuscation
        .as_ref()
        .map(Obfuscation::codec)
        .transpose()
        .map_err(|error| io::Error::new(io::ErrorKind::InvalidInput, error))
}

impl Incoming {
    pub async fn run(self, requests: mpsc::Sender<Request>) -> io::Result<()> {
        let switch = ControllerSwitch::default();
        let mut config = (*self.config).clone();
        let mut transport = (*config.transport).clone();
        transport.congestion_controller_switch(switch.clone());
        config.transport_config(Arc::new(transport));
        let connection = self
            .offer
            .accept_with(Arc::new(config))
            .map_err(io::Error::other)?
            .await
            .map_err(io::Error::other)?;
        let authenticated = Arc::new(OnceLock::new());
        let (http_streams, incoming) = mpsc::channel(64);
        let route = dispatch(
            connection.clone(),
            authenticated.clone(),
            http_streams,
            requests.clone(),
        );
        let udp = self.options.udp.map(|options| {
            receive_server(connection.clone(), options, authenticated.clone(), requests)
        });
        let http = http_session(
            connection.clone(),
            self.options,
            switch,
            authenticated,
            incoming,
        );
        let result = tokio::select! {
            result = http => result,
            () = route => Ok(()),
            () = async {
                if let Some(udp) = udp { udp.await } else { std::future::pending().await }
            } => Ok(()),
        };
        connection.close(0u32.into(), b"");
        result
    }
}

async fn dispatch(
    connection: Connection,
    authenticated: Arc<OnceLock<Arc<str>>>,
    http: mpsc::Sender<Bidi>,
    requests: mpsc::Sender<Request>,
) {
    let mut streams = JoinSet::new();
    loop {
        tokio::select! {
            _ = streams.join_next(), if !streams.is_empty() => {},
            next = connection.accept_bi() => {
                let Ok((send, mut receive)) = next else { return };
                let http = http.clone();
                let requests = requests.clone();
                let authenticated = authenticated.clone();
                let connection = connection.clone();
                streams.spawn(async move {
                    let Ok((kind, wire, len)) = tcp::read_varint(&mut receive).await else { return };
                    if kind != tcp::TCP_REQUEST {
                        let stream = Bidi::with_prefix(send, receive, Bytes::copy_from_slice(&wire[..len]));
                        let _ = http.send(stream).await;
                        return;
                    }
                    let Some(user) = authenticated.get() else { return };
                    let Ok(target) = tcp::read_target(&mut receive).await else { return };
                    let _ = requests.send(Request::Tcp(TcpRequest {
                        peer: connection.remote_address(),
                        local_ip: connection.local_ip(),
                        user: user.clone(),
                        target,
                        stream: ServerStream::new(send, receive),
                    })).await;
                });
            }
        }
    }
}

async fn http_session(
    connection: Connection,
    options: Arc<Policy>,
    controller: ControllerSwitch,
    authenticated: Arc<OnceLock<Arc<str>>>,
    incoming: mpsc::Receiver<Bidi>,
) -> io::Result<()> {
    let mut server = h3::server::builder()
        .max_field_section_size(8192)
        .build(Http3Connection::server(connection, incoming))
        .await
        .map_err(io::Error::other)?;
    let mut requests = JoinSet::new();
    loop {
        tokio::select! {
            _ = requests.join_next(), if !requests.is_empty() => {},
            request = server.accept() => {
                let Some(request) = request.map_err(io::Error::other)? else { return Ok(()) };
                let options = options.clone();
                let controller = controller.clone();
                let authenticated = authenticated.clone();
                requests.spawn(async move {
                    let (request, stream) = request.resolve_request().await.map_err(io::Error::other)?;
                    let (send, receive) = stream.split();
                    let response = match options.authenticate(&request, &controller, &authenticated) {
                        Some(rate) => auth_response(&rate, options.udp.is_some()),
                        None => match &options.masquerade {
                            Some(handler) => handler(request.map(|()| request_body(receive))).await,
                            None => not_found(request.method() == Method::HEAD),
                        },
                    };
                    send_response(send, response).await
                });
            }
        }
    }
}

impl Policy {
    fn authenticate(
        &self,
        request: &HttpRequest<()>,
        controller: &ControllerSwitch,
        authenticated: &OnceLock<Arc<str>>,
    ) -> Option<String> {
        if request.method() != Method::POST
            || request.uri().authority()?.as_str() != "hysteria"
            || request.uri().path() != "/auth"
        {
            return None;
        }
        if authenticated.get().is_some() {
            return Some(if self.receive_bps == 0 && self.ignore_client_bandwidth {
                "auto".to_owned()
            } else {
                self.receive_bps.to_string()
            });
        }
        let proposed = request
            .headers()
            .get("hysteria-cc-rx")
            .and_then(|header| header.to_str().ok())
            .and_then(|text| text.parse::<u64>().ok())
            .unwrap_or_default();
        let user = self.users.get(
            request
                .headers()
                .get("hysteria-auth")
                .map_or(&[][..], |header| header.as_bytes()),
        )?;
        if self.receive_bps > 0 && self.ignore_client_bandwidth && proposed == 0 {
            return None;
        }
        let rate = NonZeroU64::new(proposed)
            .filter(|_| self.receive_bps != 0 || !self.ignore_client_bandwidth)
            .map(|rate| NonZeroU64::new(self.send_bps).map_or(rate, |limit| rate.min(limit)));
        authenticated.get_or_init(|| {
            if let Some(rate) = rate {
                controller.select(Arc::new(BrutalConfig::new(rate)));
            } else {
                controller.select(Arc::new(self.bbr));
            }
            user.clone()
        });
        Some(if rate.is_some() {
            self.receive_bps.to_string()
        } else {
            "auto".to_owned()
        })
    }
}

async fn send_response(
    mut stream: RequestStream<Transmit, Bytes>,
    response: Response<MasqueradeBody>,
) -> io::Result<()> {
    let (parts, mut body) = response.into_parts();
    stream
        .send_response(Response::from_parts(parts, ()))
        .await
        .map_err(io::Error::other)?;
    while let Some(frame) = body.frame().await {
        match frame?.into_data() {
            Ok(data) => stream.send_data(data).await.map_err(io::Error::other)?,
            Err(frame) => {
                if let Ok(trailers) = frame.into_trailers() {
                    stream
                        .send_trailers(trailers)
                        .await
                        .map_err(io::Error::other)?;
                }
            }
        }
    }
    stream.finish().await.map_err(io::Error::other)
}

fn request_body(stream: RequestStream<Receive, Bytes>) -> MasqueradeBody {
    let frames = futures_util::stream::try_unfold(Some(stream), |stream| async move {
        let Some(mut stream) = stream else {
            return Ok(None);
        };
        if let Some(mut chunk) = stream.recv_data().await.map_err(io::Error::other)? {
            let frame = http_body::Frame::data(chunk.copy_to_bytes(chunk.remaining()));
            return Ok(Some((frame, Some(stream))));
        }
        let trailers = stream.recv_trailers().await.map_err(io::Error::other)?;
        Ok(trailers.map(|trailers| (http_body::Frame::trailers(trailers), None)))
    });
    http_body_util::StreamBody::new(frames).boxed_unsync()
}

fn auth_response(rate: &str, udp_enabled: bool) -> Response<MasqueradeBody> {
    Response::builder()
        .status(233)
        .header("hysteria-cc-rx", rate)
        .header("hysteria-udp", if udp_enabled { "true" } else { "false" })
        .header("hysteria-padding", padding(256..2048))
        .body(full_body(Bytes::new()))
        .expect("valid authentication response")
}

fn not_found(head: bool) -> Response<MasqueradeBody> {
    Response::builder()
        .status(StatusCode::NOT_FOUND)
        .header("content-type", "text/plain; charset=utf-8")
        .header("x-content-type-options", "nosniff")
        .header("content-length", 19)
        .body(full_body(if head {
            Bytes::new()
        } else {
            Bytes::from_static(b"404 page not found\n")
        }))
        .expect("valid HTTP/3 response")
}

fn full_body(data: Bytes) -> MasqueradeBody {
    Full::new(data)
        .map_err(|error| match error {})
        .boxed_unsync()
}

#[cfg(test)]
mod tests {
    use std::process::Command;
    use std::time::Duration;

    use quinn_jls::crypto::rustls::{QuicServerConfig, mihomo_quic_provider};
    use quinn_jls::rustls::{
        self, ServerConfig as TlsConfig,
        pki_types::{CertificateDer, PrivatePkcs8KeyDer},
    };
    use tokio::io::AsyncWriteExt;
    use tokio::time::timeout;

    use super::*;

    #[tokio::test]
    async fn shutdown_releases_plain_obfuscated_and_realm_listeners() {
        let identity = rcgen::generate_simple_self_signed(vec!["localhost".to_owned()]).unwrap();
        let key = PrivatePkcs8KeyDer::from(identity.signing_key.serialize_der()).into();
        let mut tls = TlsConfig::builder_with_provider(mihomo_quic_provider())
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![identity.cert.der().clone()], key)
            .unwrap();
        tls.alpn_protocols = vec![b"h3".to_vec()];
        let tls = Arc::new(QuicServerConfig::try_from(tls).unwrap());
        for (obfuscation, with_realm) in [
            (None, false),
            (Some(Obfuscation::Salamander(b"fixture".to_vec())), false),
            (None, true),
        ] {
            let mut socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let address = socket.local_addr().unwrap();
            for _ in 0..4 {
                let options = ServerOptions {
                    transport: TransportConfig::default(),
                    obfuscation: obfuscation.clone(),
                    send_bps: 0,
                    receive_bps: 0,
                    ignore_client_bandwidth: false,
                    congestion_window: 0,
                    bbr_profile: BbrProfile::Standard,
                    udp: None,
                    masquerade: None,
                };
                let (server, realm) = if with_realm {
                    let (server, realm) =
                        Server::bind_realm(socket, tls.clone(), options, &[]).unwrap();
                    (server, Some(realm))
                } else {
                    (
                        Server::bind(socket, tls.clone(), options, &[]).unwrap(),
                        None,
                    )
                };
                timeout(Duration::from_secs(3), server.close_and_release())
                    .await
                    .expect("QUIC socket release timed out");
                drop(realm);
                socket = UdpSocket::bind(address).await.unwrap();
            }
        }
    }

    #[tokio::test]
    #[ignore = "requires the pinned Go Hysteria peer executable in MAHORO_HYSTERIA_UDP_PEER"]
    async fn pinned_hysteria2_client_authenticates_and_routes_tcp() {
        pinned_client(false, false).await;
    }

    #[tokio::test]
    #[ignore = "requires the pinned Go Hysteria peer executable in MAHORO_HYSTERIA_UDP_PEER"]
    async fn pinned_hysteria2_client_multiplexes_udp_and_reuses_an_idle_id() {
        pinned_client(true, false).await;
    }

    #[tokio::test]
    #[ignore = "requires MAHORO_HYSTERIA_UDP_PEER and MAHORO_HYSTERIA_REALM_PEER"]
    async fn pinned_hysteria2_and_realm_peers_share_the_listener() {
        pinned_client(true, true).await;
    }

    async fn pinned_client(udp: bool, with_realm: bool) {
        let executable = std::env::var_os("MAHORO_HYSTERIA_UDP_PEER").unwrap();
        let material = Command::new(&executable)
            .arg("hysteria2-certificate")
            .output()
            .unwrap();
        assert!(material.status.success(), "{:?}", material.stderr);
        let material = String::from_utf8(material.stdout).unwrap();
        let (certificate, key) = material.trim().split_once('\n').unwrap();
        let mut cases = vec![("127.0.0.1:0", "plain"), ("[::1]:0", "salamander")];
        if with_realm {
            cases.push(("[::]:0", "plain"));
        }
        for (address, mode) in cases {
            let mut tls = TlsConfig::builder_with_provider(mihomo_quic_provider())
                .with_protocol_versions(&[&rustls::version::TLS13])
                .unwrap()
                .with_no_client_auth()
                .with_single_cert(
                    vec![CertificateDer::from(hex::decode(certificate).unwrap())],
                    PrivatePkcs8KeyDer::from(hex::decode(key).unwrap()).into(),
                )
                .unwrap();
            tls.alpn_protocols = vec![b"h3".to_vec()];
            let tls = Arc::new(QuicServerConfig::try_from(tls).unwrap());
            let socket = UdpSocket::bind(address).await.unwrap();
            let options = ServerOptions {
                transport: TransportConfig::default(),
                obfuscation: (mode == "salamander")
                    .then(|| Obfuscation::Salamander(b"\0fixture\xff".to_vec())),
                send_bps: 20_000_000,
                receive_bps: 30_000_000,
                ignore_client_bandwidth: false,
                congestion_window: 0,
                bbr_profile: BbrProfile::Standard,
                udp: udp.then_some(UdpOptions {
                    mtu: 600,
                    idle_timeout: Duration::from_millis(350),
                }),
                masquerade: None,
            };
            let users = &[("fixture-user".to_owned(), "fixture-密码".to_owned())];
            let (listener, realm) = if with_realm {
                let (listener, realm) = Server::bind_realm(socket, tls, options, users).unwrap();
                (listener, Some(realm))
            } else {
                (Server::bind(socket, tls, options, users).unwrap(), None)
            };
            let mut destination = listener.local_addr().unwrap();
            if destination.ip().is_unspecified() {
                destination.set_ip(std::net::Ipv4Addr::LOCALHOST.into());
            }
            let (requests, mut incoming) = mpsc::channel(8);
            let accept = tokio::spawn(async move {
                let mut connections = JoinSet::new();
                loop {
                    tokio::select! {
                        _ = connections.join_next(), if !connections.is_empty() => {},
                        Some(offer) = listener.accept() => {
                            connections.spawn(offer.run(requests.clone()));
                        }
                    }
                }
            });
            let executable = executable.clone();
            let certificate = certificate.to_owned();
            let probe = tokio::task::spawn_blocking(move || {
                let destination = destination.to_string();
                Command::new(executable)
                    .args([
                        "hysteria2-client",
                        &destination,
                        mode,
                        &certificate,
                        if udp { "udp" } else { "tcp" },
                    ])
                    .output()
                    .unwrap()
            });
            let serve = async {
                let mut tasks = JoinSet::new();
                let mut targets = Vec::new();
                let mut source = None;
                for _ in 0..if udp { 6 } else { 3 } {
                    let request = incoming.recv().await.unwrap();
                    let (user, peer, local_ip) = match request {
                        Request::Tcp(request) => {
                            let target = request.target.to_string();
                            let reject = target == "reject.invalid:80";
                            targets.push(target);
                            tasks.spawn(async move {
                                if reject {
                                    request.stream.reject("fixture rejected target").await
                                } else {
                                    let (mut read, mut write) = tokio::io::split(request.stream);
                                    tokio::io::copy(&mut read, &mut write).await?;
                                    write.shutdown().await
                                }
                            });
                            (request.user, request.peer, request.local_ip)
                        }
                        Request::Udp(request) => {
                            tasks.spawn(async move {
                                while let Ok((bytes, target)) =
                                    request.association.recv_from().await
                                {
                                    assert_eq!(target.to_string(), "[2001:db8::10]:5353");
                                    request.association.send_to(&bytes, &target).await?;
                                }
                                Ok(())
                            });
                            (request.user, request.peer, request.local_ip)
                        }
                    };
                    assert_eq!(&*user, "fixture-user");
                    assert!(source.get_or_insert(peer) == &peer);
                    assert!(local_ip.is_none_or(|ip| ip.is_loopback()));
                }
                targets.sort();
                assert_eq!(
                    targets,
                    [
                        "[2001:db8::2]:8443",
                        "echo.example:443",
                        "reject.invalid:80"
                    ]
                );
                while tasks.join_next().await.is_some() {}
            };
            timeout(Duration::from_secs(12), async {
                tokio::join!(
                    async {
                        let output = probe.await.unwrap();
                        assert!(
                            output.status.success(),
                            "{}",
                            String::from_utf8_lossy(&output.stderr)
                        );
                    },
                    serve,
                    async {
                        if let Some(realm) = realm {
                            super::super::realm::tests::exercise_listener(&realm, destination)
                                .await;
                        }
                    }
                )
            })
            .await
            .unwrap();
            accept.abort();
            let _ = accept.await;
            eprintln!(
                "{address}: pinned Go client exchanged Hysteria 2 {} over {mode}",
                if udp { "TCP and UDP" } else { "TCP" }
            );
        }
    }
}
