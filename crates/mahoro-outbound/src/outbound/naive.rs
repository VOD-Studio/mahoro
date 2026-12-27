//! Native Rust NaiveProxy outbound over HTTP/1.1, HTTP/2 (TLS), and HTTP/3 (QUIC) with UoT v1/v2.

use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use mahoro_common::metadata::Metadata;
use mahoro_common::structure::StructureDecoder;
use mahoro_dns::resolver::IpFamily;
use mahoro_tls::ca::{global_trust_roots, pem_has_certificates};
use mahoro_tls::client::TlsClientOptions;
use mahoro_tls::fingerprint;
use mahoro_transport::hysteria::PATH_MTU_DISCOVERY_AVAILABLE;
use mahoro_transport::naive::client::{
    ClientConfig, DEFAULT_IDLE_TIMEOUT, H2Dialed, H2Pool, H3Pool, connect_h1,
};
use mahoro_transport::naive::quic::{client_endpoint_config, client_transport_config};
use mahoro_transport::uot::{UotClient, UotVersion};
use mahoro_transport::xhttp::QuicDialed;
use quinn_jls::ClientConfig as QuicClientTransportConfig;
use quinn_jls::crypto::rustls::{QuicClientConfig, mihomo_quic_provider};
use quinn_jls::rustls::client::Resumption;
use tokio::time::timeout;

use super::{ech, quic_socket, resolve_proxy_addrs, resolve_proxy_peer};
use crate::adapter::{
    BoxFuture, BoxedStream, DelayHistory, DelayStore, DialContext, DirectIpPreference,
    ProxyAdapter, ProxyType, TrackedDatagram, resolve_udp_target, with_remote_ip,
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Protocol {
    Http,
    Https,
    Quic,
}

pub(super) struct Naive {
    name: String,
    endpoint: Arc<ServerEndpoint>,
    client_config: ClientConfig,
    transport: Transport,
    udp: bool,
    uot_enabled: bool,
    uot_version: UotVersion,
    delays: DelayStore,
}

struct ServerEndpoint {
    server: String,
    port: u16,
    tls: TlsClientOptions,
    has_custom_ca: bool,
    interface: Option<String>,
    routing_mark: Option<u32>,
    preference: DirectIpPreference,
}

enum Transport {
    Http,
    Https(H2Pool),
    Quic { pool: H3Pool, idle_timeout_ms: u32 },
}

struct ParsedOptions {
    protocol: Protocol,
    server: String,
    port: u16,
    tls: TlsClientOptions,
    has_custom_ca: bool,
    client_config: ClientConfig,
    interface: Option<String>,
    routing_mark: Option<u32>,
    preference: DirectIpPreference,
    udp: bool,
    uot_enabled: bool,
    uot_version: UotVersion,
}

fn valid_host(host: &str) -> bool {
    if host.parse::<IpAddr>().is_ok() {
        return !host.contains('%');
    }
    if host.is_empty() || host.len() > 254 {
        return false;
    }
    host.bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_'))
}

fn parse_options(
    server: String,
    port: i64,
    fields: &StructureDecoder<'_>,
) -> Result<ParsedOptions, String> {
    let text = |key| {
        fields
            .get_string_opt(key)
            .map_err(|error| error.to_string())
    };
    let integer = |key| {
        fields
            .get_i64_opt(key)
            .map(Option::unwrap_or_default)
            .map_err(|error| error.to_string())
    };
    let flag = |key| {
        fields
            .get_bool_opt(key)
            .map(Option::unwrap_or_default)
            .map_err(|error| error.to_string())
    };

    let insecure_concurrency = integer("insecure-concurrency")?;
    if insecure_concurrency < 0 || insecure_concurrency > i64::from(i32::MAX) {
        return Err("naive: invalid insecure-concurrency".to_owned());
    }
    let idle_timeout_secs = integer("idle-timeout")?;
    if idle_timeout_secs < 0 || idle_timeout_secs > i64::from(i32::MAX) {
        return Err("naive: invalid idle-timeout".to_owned());
    }
    let tunnel_timeout_secs = integer("tunnel-timeout")?;
    if tunnel_timeout_secs < 0 || tunnel_timeout_secs > i64::from(i32::MAX) {
        return Err("naive: invalid tunnel-timeout".to_owned());
    }

    let uot_version = match integer("udp-over-tcp-version")? {
        0 | 1 => UotVersion::Legacy,
        2 => UotVersion::V2,
        other => return Err(format!("naive: invalid udp-over-tcp-version: {other}")),
    };

    let ech = ech::parse(fields.get("ech-opts"))?;
    let protocol_str = text("protocol")?.unwrap_or_default();
    let protocol = match protocol_str.as_str() {
        "" | "https" => Protocol::Https,
        "http" => Protocol::Http,
        "quic" => Protocol::Quic,
        other => return Err(format!("naive: unsupported protocol {other:?}")),
    };
    if protocol == Protocol::Http && ech.is_some() {
        return Err("naive: ECH requires https or quic".to_owned());
    }
    if !valid_host(&server) || !(1..=65535).contains(&port) {
        return Err("naive: invalid server or port".to_owned());
    }
    let port = port as u16;

    let sni = text("sni")?.filter(|value| !value.is_empty());
    let server_name = sni.unwrap_or_else(|| server.clone());
    if !valid_host(&server_name) {
        return Err("naive: invalid server name".to_owned());
    }

    let username = text("username")?.unwrap_or_default();
    let password = text("password")?.unwrap_or_default();
    let extra_headers = text("extra-headers")?.unwrap_or_default();
    let client_config = ClientConfig::new(
        &username,
        &password,
        &extra_headers,
        insecure_concurrency as usize,
        Duration::from_secs(idle_timeout_secs as u64),
        Duration::from_secs(tunnel_timeout_secs as u64),
    )?;

    let ca = text("ca")?.unwrap_or_default();
    let has_custom_ca = protocol != Protocol::Http && !ca.is_empty();
    if has_custom_ca && !pem_has_certificates(ca.as_bytes()) {
        return Err("naive: ca contains no valid certificates".to_owned());
    }

    let tls = TlsClientOptions {
        server_name: Some(server_name),
        alpn: match protocol {
            Protocol::Quic => vec!["h3".to_owned()],
            _ => vec!["h2".to_owned(), "http/1.1".to_owned()],
        },
        custom_ca_pems: if has_custom_ca { vec![ca] } else { Vec::new() },
        disable_embed_ca: has_custom_ca,
        client_fingerprint: Some("chrome".to_owned()),
        ech,
        ..Default::default()
    };

    let routing_mark = integer("routing-mark")? as u32;
    Ok(ParsedOptions {
        protocol,
        server,
        port,
        tls,
        has_custom_ca,
        client_config,
        interface: text("interface-name")?.filter(|value| !value.is_empty()),
        routing_mark: (routing_mark != 0).then_some(routing_mark),
        preference: DirectIpPreference::from_config(&text("ip-version")?.unwrap_or_default()),
        udp: flag("udp")?,
        uot_enabled: flag("udp-over-tcp")?,
        uot_version,
    })
}

impl Naive {
    pub(super) fn validate(
        server: &str,
        port: i64,
        fields: &StructureDecoder<'_>,
    ) -> Result<(), String> {
        parse_options(server.to_owned(), port, fields).map(drop)
    }

    pub(super) fn from_config(
        name: String,
        server: String,
        port: u16,
        fields: &StructureDecoder<'_>,
    ) -> Result<Self, String> {
        let parsed = parse_options(server, i64::from(port), fields)?;
        let transport = match parsed.protocol {
            Protocol::Http => Transport::Http,
            Protocol::Https => Transport::Https(H2Pool::new(parsed.client_config.concurrency)),
            Protocol::Quic => {
                let idle_ms = parsed
                    .client_config
                    .idle_timeout
                    .as_millis()
                    .clamp(1_000, u128::from(u32::MAX)) as u32;
                Transport::Quic {
                    pool: H3Pool::new(parsed.client_config.concurrency),
                    idle_timeout_ms: idle_ms
                        .max(DEFAULT_IDLE_TIMEOUT.as_millis().min(180_000) as u32),
                }
            }
        };
        Ok(Self {
            name,
            endpoint: Arc::new(ServerEndpoint {
                server: parsed.server,
                port: parsed.port,
                tls: parsed.tls,
                has_custom_ca: parsed.has_custom_ca,
                interface: parsed.interface,
                routing_mark: parsed.routing_mark,
                preference: parsed.preference,
            }),
            client_config: parsed.client_config,
            transport,
            udp: parsed.udp,
            uot_enabled: parsed.uot_enabled,
            uot_version: parsed.uot_version,
            delays: DelayStore::default(),
        })
    }

    async fn open_target(&self, target: &str, ctx: &DialContext) -> io::Result<BoxedStream> {
        let (stream, peer) = match &self.transport {
            Transport::Http => {
                let (tcp, peer) = self.endpoint.dial_tcp(ctx).await?;
                let stream = connect_h1(tcp, target, &self.client_config).await?;
                (stream, peer)
            }
            Transport::Https(pool) => {
                pool.open(target, &self.client_config, || self.endpoint.dial_tls(ctx))
                    .await?
            }
            Transport::Quic {
                pool,
                idle_timeout_ms,
            } => {
                let idle_ms = *idle_timeout_ms;
                pool.open(target, &self.client_config, || {
                    self.endpoint.dial_quic(ctx, idle_ms)
                })
                .await?
            }
        };
        Ok(with_remote_ip(Box::new(stream), peer))
    }
}

impl ServerEndpoint {
    async fn dial_tcp(&self, ctx: &DialContext) -> io::Result<(BoxedStream, Option<IpAddr>)> {
        let stream: BoxedStream =
            if let Some(stream) = ctx.dial_via_proxy(&self.server, self.port).await? {
                stream
            } else {
                let targets = resolve_proxy_addrs(
                    &self.server,
                    self.port,
                    self.preference.only(),
                    &ctx.resolver,
                )
                .await?;
                let mut options = ctx.dialer.default_options().clone();
                options.interface_name = self.interface.clone().or(options.interface_name);
                options.routing_mark = self.routing_mark.or(options.routing_mark);
                let tcp = if let Some(family) = self.preference.preferred() {
                    ctx.dialer
                        .dial_tcp_preferred(&targets, family == IpFamily::V6, Some(&options))
                        .await?
                } else {
                    ctx.dialer
                        .dial_tcp_concurrent(&targets, Some(&options))
                        .await?
                };
                Box::new(tcp)
            };
        let peer = stream.remote_ip();
        Ok((stream, peer))
    }

    async fn dial_tls(&self, ctx: &DialContext) -> io::Result<H2Dialed> {
        let (tcp, peer) = self.dial_tcp(ctx).await?;
        let options = ech::resolve(&self.tls, &self.server, ctx).await?;
        let tls_stream = if self.has_custom_ca {
            fingerprint::connect(tcp, &options, &self.server, false)
                .await
                .map_err(|(error, _)| io::Error::other(error))?
        } else {
            let roots = global_trust_roots(ctx.custom_trust_certificates());
            fingerprint::connect_with_roots(tcp, &options, &self.server, roots, false)
                .await
                .map_err(|(error, _)| io::Error::other(error))?
        };
        let http1_only = tls_stream.alpn_protocol() == Some(b"http/1.1");
        Ok(H2Dialed {
            stream: Box::new(tls_stream),
            peer,
            http1_only,
        })
    }

    async fn dial_quic(&self, ctx: &DialContext, idle_timeout_ms: u32) -> io::Result<QuicDialed> {
        let mut dial_options = ctx.dialer.default_options().clone();
        dial_options.interface_name = self.interface.clone().or(dial_options.interface_name);
        dial_options.routing_mark = self.routing_mark.or(dial_options.routing_mark);
        timeout(dial_options.connect_timeout, async {
            let mut options = ech::resolve(&self.tls, &self.server, ctx)
                .await?
                .into_owned();
            options.alpn = vec!["h3".to_owned()];
            if !self.has_custom_ca {
                options
                    .custom_ca_pems
                    .extend_from_slice(ctx.custom_trust_certificates());
            }
            let server_name = options.server_name.as_deref().unwrap_or(&self.server);
            let mut tls = mahoro_tls::quic::client_config(&options, mihomo_quic_provider())
                .map_err(io::Error::other)?;
            tls.resumption = Resumption::disabled();
            let crypto = QuicClientConfig::try_from(tls).map_err(io::Error::other)?;
            let mut config = QuicClientTransportConfig::new(Arc::new(crypto));
            config.transport_config(Arc::new(client_transport_config(idle_timeout_ms)));
            let peer =
                resolve_proxy_peer(&self.server, self.port, self.preference, &ctx.resolver).await?;
            let endpoint = quic_socket::open_endpoint_config(
                ctx,
                peer,
                &dial_options,
                None,
                client_endpoint_config(),
                PATH_MTU_DISCOVERY_AVAILABLE,
            )
            .await?;
            let connection = endpoint
                .connect_with(config, peer, server_name)
                .map_err(io::Error::other)?
                .await
                .map_err(io::Error::other)?;
            Ok(QuicDialed {
                connection,
                endpoint,
                peer: Some(peer.ip().to_canonical()),
            })
        })
        .await?
    }
}

impl ProxyAdapter for Naive {
    fn name(&self) -> &str {
        &self.name
    }

    fn proxy_type(&self) -> ProxyType {
        ProxyType::Naive
    }

    fn support_udp(&self) -> bool {
        self.udp && self.uot_enabled
    }

    fn support_uot(&self) -> bool {
        self.uot_enabled
    }

    fn dial_tcp<'a>(
        &'a self,
        metadata: &'a Metadata,
        ctx: &'a DialContext,
    ) -> BoxFuture<'a, io::Result<BoxedStream>> {
        Box::pin(async move {
            let target = metadata.remote_address();
            self.open_target(&target, ctx).await
        })
    }

    fn dial_datagram<'a>(
        &'a self,
        metadata: &'a Metadata,
        ctx: &'a DialContext,
    ) -> BoxFuture<'a, io::Result<TrackedDatagram>> {
        Box::pin(async move {
            if !self.uot_enabled {
                return Err(io::Error::new(
                    io::ErrorKind::Unsupported,
                    "Naive UDP-over-TCP is disabled",
                ));
            }
            let destination: SocketAddr = resolve_udp_target(&ctx.resolver, metadata).await?;
            let uot_target = self.uot_version.destination().to_string();
            let stream = self.open_target(&uot_target, ctx).await?;
            let socket = UotClient::connect(stream, self.uot_version, destination).await?;
            Ok(TrackedDatagram {
                socket: Box::new(socket),
                destination,
                direct_ip_preference: None,
                chain: crate::adapter::display_chain(self.name()),
                provider_chain: crate::adapter::provider_chain(self.provider_name()),
                remote_destination: self.endpoint.server.clone(),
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

#[cfg(test)]
mod tests {
    use super::*;
    use indexmap::IndexMap;
    use mahoro_common::structure::DynValue;
    use mahoro_dns::resolver::DnsResolver;
    use mahoro_net::dialer::Dialer;
    use mahoro_transport::naive::server::{Handler, Relay, serve};
    use mahoro_transport::sing_mux::MuxStream;
    use mahoro_transport::socks5::SocksAddr;
    use mahoro_transport::uot::UotVersion;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    struct LoopbackHandler;

    impl Handler for LoopbackHandler {
        fn verify_user(&self, username: &[u8], password: &[u8]) -> Option<String> {
            (username == b"alice" && password == b"pass:word").then(|| "alice".to_owned())
        }

        fn relay<'a>(
            &'a self,
            target: SocksAddr,
            _user: String,
            stream: &'a mut dyn MuxStream,
        ) -> Relay<'a> {
            Box::pin(async move {
                if let SocksAddr::Domain(host, _) = &target
                    && let Some(ver) = UotVersion::for_destination(host)
                {
                    let _mode = ver.accept(stream).await?;
                    // Read one IPv4 UoT frame: family(0x00) + ip(4) + port(2) + len(2 BE) + payload
                    let mut hdr = [0u8; 9];
                    stream.read_exact(&mut hdr).await?;
                    let payload_len = usize::from(u16::from_be_bytes([hdr[7], hdr[8]]));
                    let mut payload = vec![0u8; payload_len];
                    stream.read_exact(&mut payload).await?;
                    stream.write_all(&hdr).await?;
                    stream.write_all(&payload).await?;
                    return stream.flush().await;
                }
                let mut buf = [0u8; 4096];
                loop {
                    let n = stream.read(&mut buf).await?;
                    if n == 0 {
                        return Ok(());
                    }
                    stream.write_all(&buf[..n]).await?;
                    stream.flush().await?;
                }
            })
        }
    }

    fn dial_ctx() -> DialContext {
        DialContext::new(
            Arc::new(Dialer::default()),
            Arc::new(DnsResolver::new(
                mahoro_dns::resolver::ResolverConfig::default(),
            )),
        )
    }

    #[test]
    fn validation_rejects_invalid_options_with_reference_messages() {
        for (json, server, port, expected) in [
            (
                r#"{"insecure-concurrency": -1}"#,
                "example.com",
                443,
                "naive: invalid insecure-concurrency",
            ),
            (
                r#"{"idle-timeout": -1}"#,
                "example.com",
                443,
                "naive: invalid idle-timeout",
            ),
            (
                r#"{"tunnel-timeout": -1}"#,
                "example.com",
                443,
                "naive: invalid tunnel-timeout",
            ),
            (
                r#"{"udp-over-tcp-version": 3}"#,
                "example.com",
                443,
                "naive: invalid udp-over-tcp-version: 3",
            ),
            (
                r#"{"protocol": "ftp"}"#,
                "example.com",
                443,
                "naive: unsupported protocol \"ftp\"",
            ),
            (
                r#"{"protocol": "http", "ech-opts": {"enable": true}}"#,
                "example.com",
                80,
                "naive: ECH requires https or quic",
            ),
            (r#"{}"#, "example.com", 0, "naive: invalid server or port"),
            (
                r#"{"sni": "bad host"}"#,
                "example.com",
                443,
                "naive: invalid server name",
            ),
            (
                r#"{"ca": "not-a-cert"}"#,
                "example.com",
                443,
                "naive: ca contains no valid certificates",
            ),
        ] {
            let map: IndexMap<String, DynValue> = mahoro_common::yaml::from_str(json).unwrap();
            let decoder = StructureDecoder::new_proxy_or_inbound(&map);
            let err = Naive::validate(server, port, &decoder).unwrap_err();
            assert_eq!(err, expected, "{json}");
        }
    }

    #[tokio::test]
    async fn loopback_http1_and_uot_v1_v2_work_end_to_end() {
        let ctx = dial_ctx();
        let target_meta = Metadata {
            host: "target.example".to_owned(),
            dst_port: 443,
            ..Default::default()
        };

        let http_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let http_port = http_listener.local_addr().unwrap().port();
        let http_task = tokio::spawn(async move {
            let handler = Arc::new(LoopbackHandler);
            loop {
                let Ok((s, _)) = http_listener.accept().await else {
                    break;
                };
                let h = handler.clone();
                tokio::spawn(async move {
                    let _ = serve(s, h).await;
                });
            }
        });

        for version in [1, 2] {
            let json = format!(
                r#"{{"username":"alice","password":"pass:word","protocol":"http","udp":true,"udp-over-tcp":true,"udp-over-tcp-version":{version}}}"#
            );
            let map: IndexMap<String, DynValue> = mahoro_common::yaml::from_str(&json).unwrap();
            let adapter = Naive::from_config(
                format!("n-http-v{version}"),
                "127.0.0.1".into(),
                http_port,
                &StructureDecoder::new_proxy_or_inbound(&map),
            )
            .unwrap();
            assert!(adapter.support_udp());
            assert!(adapter.support_uot());

            let mut s = adapter.dial_tcp(&target_meta, &ctx).await.unwrap();
            s.write_all(b"hello-http1").await.unwrap();
            s.flush().await.unwrap();
            let mut out = [0u8; 11];
            s.read_exact(&mut out).await.unwrap();
            assert_eq!(&out, b"hello-http1");
            drop(s);

            let udp_meta = Metadata {
                dst_ip: Some("127.0.0.1".parse().unwrap()),
                dst_port: 5353,
                ..Default::default()
            };
            let dgram = adapter.dial_datagram(&udp_meta, &ctx).await.unwrap();
            let dst: SocketAddr = "127.0.0.1:5353".parse().unwrap();
            let payload = format!("uot-v{version}");
            dgram.socket.send_to(payload.as_bytes(), dst).await.unwrap();
            let mut pkt = [0u8; 64];
            let (n, src) = dgram.socket.recv_from(&mut pkt).await.unwrap();
            assert_eq!((&pkt[..n], src), (payload.as_bytes(), dst));
        }

        http_task.abort();
    }
}
