//! Shadowsocks (AEAD, SS-2022, Legacy) and ShadowsocksR outbound adapters.

use std::borrow::Cow;
use std::io;
use std::net::SocketAddr;
use std::path::Path;
use std::sync::Arc;

use indexmap::IndexMap;
use mahoro_common::metadata::Metadata;
use mahoro_common::structure::{DynValue, StructureDecoder};
use mahoro_dns::resolver::IpFamily;
use mahoro_transport::shadowsocks::embedded::EmbeddedCipher;
use mahoro_transport::shadowsocks::shadowstream::LegacyCipher;
use mahoro_transport::shadowsocks::{self, Ss2022Udp, SsCipherKind, SsStream};
use mahoro_transport::socks5::SocksAddr;
use mahoro_transport::ssr::http_obfs::{HttpMode as SsrHttpMode, HttpObfs as SsrHttpObfs};
use mahoro_transport::ssr::random_head as ssr_random_head;
use mahoro_transport::ssr::tls_ticket::{OVERHEAD as SSR_TLS_OVERHEAD, TlsTicket as SsrTlsTicket};
use mahoro_transport::ssr::{AuthProtocol, SsrAuth};
use mahoro_transport::uot::{UotClient, UotVersion};
use tokio::io::AsyncWriteExt;

use super::{
    DatagramRelay, JlsTransport, SimpleObfsOptions, StreamTls, TlsPlugin, dial_server_stream,
    dial_server_transport, get_bool, get_str, kcptun, metadata_to_socks_addr, parse_jls_plugin,
    parse_restls_plugin, parse_shadow_tls_plugin, shadowsocks_plugin,
};
use crate::adapter::{
    BoxFuture, BoxedStream, DatagramSocket, DelayStore, DialContext, ProxyAdapter, ProxyType,
    TrackedDatagram, UdpResolution, with_remote_ip,
};

#[derive(Debug)]
pub struct ShadowsocksAdapter {
    name: String,
    server: String,
    port: u16,
    proxy_type: ProxyType,
    cipher: ShadowsocksCipher,
    udp: bool,
    udp_transport: ShadowsocksUdpTransport,
    plugin: Option<ShadowsocksPlugin>,
    ssr_auth: Option<Arc<SsrAuth>>,
    delays: DelayStore,
}

#[derive(Debug)]
enum ShadowsocksPlugin {
    WebSocket(Box<shadowsocks_plugin::WebSocketPlugin>),
    SimpleObfs(SimpleObfsOptions),
    SsrHttp(Arc<SsrHttpObfs>),
    SsrRandomHead,
    SsrTlsTicket(Arc<SsrTlsTicket>),
    Jls(JlsTransport),
    Tls(Box<TlsPlugin>),
    Kcptun(Box<kcptun::Client>),
}

#[derive(Debug)]
enum ShadowsocksCipher {
    Aead {
        kind: SsCipherKind,
        key: Vec<u8>,
        identities: Vec<Vec<u8>>,
    },
    Stream(LegacyCipher),
    Plain,
}

#[derive(Debug, Clone, Copy)]
enum ShadowsocksUdpTransport {
    Datagram,
    Stream(UotVersion),
}

impl ShadowsocksAdapter {
    pub fn new(
        name: String,
        server: String,
        port: u16,
        cipher_name: &str,
        password: &str,
        udp: bool,
    ) -> Result<Self, String> {
        Self::new_with_password(name, server, port, cipher_name, password.as_bytes(), udp)
    }

    pub(super) fn from_ss_config(
        name: String,
        server: String,
        port: u16,
        udp: bool,
        map: &IndexMap<String, DynValue>,
        decoder: &StructureDecoder<'_>,
        home: &Path,
    ) -> Result<Self, String> {
        let cipher =
            get_str(map, "cipher").ok_or_else(|| format!("ss proxy `{name}` missing `cipher`"))?;
        let password = match map.get("password") {
            Some(DynValue::ByteString(bytes)) => Cow::Borrowed(bytes.as_slice()),
            _ => Cow::Owned(
                get_str(map, "password")
                    .ok_or_else(|| format!("ss proxy `{name}` missing `password`"))?
                    .into_bytes(),
            ),
        };
        let mut adapter = Self::new_with_password(name, server, port, &cipher, &password, udp)?;
        let plugin = get_str(map, "plugin");
        adapter.plugin = match plugin.as_deref() {
            Some(plugin @ ("v2ray-plugin" | "gost-plugin")) => {
                use shadowsocks_plugin::{WebSocketPlugin, WebSocketPluginKind};
                let kind = if plugin == "gost-plugin" {
                    WebSocketPluginKind::Gost
                } else {
                    WebSocketPluginKind::V2ray
                };
                Some(ShadowsocksPlugin::WebSocket(Box::new(
                    WebSocketPlugin::parse(
                        kind,
                        map.get("plugin-opts"),
                        &adapter.server,
                        port,
                        home,
                    )?,
                )))
            }
            Some("obfs") => Some(ShadowsocksPlugin::SimpleObfs(SimpleObfsOptions::parse(
                map.get("plugin-opts"),
            )?)),
            Some("kcptun") => Some(ShadowsocksPlugin::Kcptun(Box::new(kcptun::Client::parse(
                map.get("plugin-opts"),
                decoder,
                &adapter.server,
                port,
            )?))),
            Some("jls") => {
                let empty = IndexMap::new();
                let options = match map.get("plugin-opts") {
                    None | Some(DynValue::Null) => &empty,
                    Some(DynValue::Map(options)) => options,
                    Some(_) => return Err("JLS plugin options must be a mapping".to_owned()),
                };
                let fields = StructureDecoder::new_weak(map);
                Some(ShadowsocksPlugin::Jls(parse_jls_plugin(
                    &StructureDecoder::new_weak(options),
                    &fields,
                )?))
            }
            Some(mode @ ("restls" | "shadow-tls")) => {
                let empty = IndexMap::new();
                let options = match map.get("plugin-opts") {
                    None | Some(DynValue::Null) => &empty,
                    Some(DynValue::Map(options)) => options,
                    Some(_) => return Err(format!("{mode} plugin options must be a mapping")),
                };
                let address = if adapter.server.contains(':') {
                    format!("[{}]:{port}", adapter.server)
                } else {
                    format!("{}:{port}", adapter.server)
                };
                let options = StructureDecoder::new_weak(options);
                let fields = StructureDecoder::new_weak(map);
                let tls = if mode == "restls" {
                    parse_restls_plugin(&options, &fields)
                } else {
                    parse_shadow_tls_plugin(&options, &fields, home)
                }
                .map_err(|error| format!("ss {address} initialize {mode}-plugin error: {error}"))?;
                Some(ShadowsocksPlugin::Tls(Box::new(tls)))
            }
            _ => None,
        };
        let version = StructureDecoder::new_weak(map)
            .get_i64_opt("udp-over-tcp-version")
            .map_err(|error| error.to_string())?
            .unwrap_or_default();
        let version = match version {
            0 | 1 => UotVersion::Legacy,
            2 => UotVersion::V2,
            _ => return Err(format!("unknown udp over tcp protocol version: {version}")),
        };
        adapter.udp_transport =
            if plugin.as_deref() == Some("kcptun") || get_bool(map, "udp-over-tcp", false) {
                ShadowsocksUdpTransport::Stream(version)
            } else {
                ShadowsocksUdpTransport::Datagram
            };
        Ok(adapter)
    }

    fn new_with_password(
        name: String,
        server: String,
        port: u16,
        cipher_name: &str,
        password: &[u8],
        udp: bool,
    ) -> Result<Self, String> {
        let cipher = match SsCipherKind::parse(cipher_name) {
            Ok(kind) => {
                let (identities, password) = if kind.supports_ss2022_identities() {
                    let mut keys = password.rsplitn(2, |byte| *byte == b':');
                    let key = keys.next().unwrap_or_default();
                    (keys.next(), key)
                } else {
                    (None, password)
                };
                let key = kind
                    .derive_master_key_bytes(password)
                    .map_err(|error| error.to_string())?;
                let identities = identities
                    .into_iter()
                    .flat_map(|keys| keys.split(|byte| *byte == b':'))
                    .map(|key| {
                        kind.derive_master_key_bytes(key)
                            .map_err(|error| error.to_string())
                    })
                    .collect::<Result<_, _>>()?;
                ShadowsocksCipher::Aead {
                    kind,
                    key,
                    identities,
                }
            }
            Err(_) if cipher_name == "none" => ShadowsocksCipher::Plain,
            Err(error) => {
                if cipher_name.bytes().any(|byte| byte.is_ascii_uppercase())
                    || !LegacyCipher::supports(cipher_name)
                {
                    return Err(error.to_string());
                }
                if password.is_empty() {
                    return Err("missing password".to_owned());
                }
                let cipher =
                    LegacyCipher::parse(cipher_name, password).ok_or_else(|| error.to_string())?;
                ShadowsocksCipher::Stream(cipher)
            }
        };
        Ok(Self::with_cipher(
            name,
            server,
            port,
            ProxyType::Shadowsocks,
            cipher,
            udp,
        ))
    }

    pub(super) fn new_ssr(
        name: String,
        server: String,
        port: u16,
        fields: &StructureDecoder<'_>,
    ) -> Result<Self, String> {
        let string = |key| fields.get_string(key).map_err(|error| error.to_string());
        let method = string("cipher")?;
        let password = match fields.get("password") {
            Some(DynValue::ByteString(bytes)) => Cow::Borrowed(bytes.as_slice()),
            _ => Cow::Owned(string("password")?.into_bytes()),
        };
        let obfs = string("obfs")?;
        let protocol = string("protocol")?;
        let udp = fields
            .get_bool_opt("udp")
            .map_err(|error| error.to_string())?
            .unwrap_or_default();
        let address = || {
            if server.contains(':') {
                format!("[{server}]:{port}")
            } else {
                format!("{server}:{port}")
            }
        };
        let embedded_name = if method == "none" {
            "dummy"
        } else {
            method.as_str()
        };
        let embedded =
            EmbeddedCipher::pick(embedded_name, &[], password.as_ref()).map_err(|error| {
                format!(
                    "ssr {} cipher: {method} initialize error: {error}",
                    address()
                )
            })?;
        let cipher = match embedded {
            EmbeddedCipher::Plain if embedded_name == "dummy" => ShadowsocksCipher::Plain,
            EmbeddedCipher::Legacy(cipher) => ShadowsocksCipher::Stream(cipher),
            _ => {
                return Err(format!(
                    "{method} is not none or a supported stream cipher in ssr"
                ));
            }
        };
        let legacy = match &cipher {
            ShadowsocksCipher::Stream(cipher) => Some(cipher),
            _ => None,
        };
        let parameter = |key| match fields.get(key) {
            Some(DynValue::ByteString(bytes)) => Ok(Cow::Borrowed(bytes.as_slice())),
            _ => fields
                .get_string_opt(key)
                .map(|value| Cow::Owned(value.unwrap_or_default().into_bytes()))
                .map_err(|error| error.to_string()),
        };
        let plugin = if let Some(mode) = SsrHttpMode::parse(&obfs) {
            let param = parameter("obfs-param")?;
            Some(ShadowsocksPlugin::SsrHttp(Arc::new(SsrHttpObfs::new(
                mode,
                &server,
                port,
                param.as_ref(),
                legacy,
            ))))
        } else {
            match obfs.as_str() {
                "plain" => None,
                "random_head" => Some(ShadowsocksPlugin::SsrRandomHead),
                "tls1.2_ticket_auth" | "tls1.2_ticket_fastauth" => {
                    let param = parameter("obfs-param")?;
                    Some(ShadowsocksPlugin::SsrTlsTicket(Arc::new(
                        SsrTlsTicket::new(&server, param.as_ref(), legacy, password.as_ref()),
                    )))
                }
                _ => {
                    return Err(format!(
                        "ssr {} initialize obfs error: Obfs {obfs} not supported",
                        address()
                    ));
                }
            }
        };
        let protocol = match protocol.as_str() {
            "origin" => None,
            "auth_sha1_v4" => Some(AuthProtocol::Sha1V4),
            "auth_aes128_md5" => Some(AuthProtocol::Aes128Md5),
            "auth_aes128_sha1" => Some(AuthProtocol::Aes128Sha1),
            "auth_chain_a" => Some(AuthProtocol::ChainA),
            "auth_chain_b" => Some(AuthProtocol::ChainB),
            _ => {
                return Err(format!(
                    "ssr {} initialize protocol error: protocol {protocol} not supported",
                    address()
                ));
            }
        };
        let auth = if let Some(protocol) = protocol {
            let param = parameter("protocol-param")?;
            let overhead = if matches!(plugin, Some(ShadowsocksPlugin::SsrTlsTicket(_))) {
                SSR_TLS_OVERHEAD
            } else {
                0
            };
            Some(Arc::new(SsrAuth::with_obfs_overhead(
                protocol,
                legacy,
                password.as_ref(),
                param.as_ref(),
                overhead,
            )))
        } else {
            None
        };
        let mut adapter =
            Self::with_cipher(name, server, port, ProxyType::ShadowsocksR, cipher, udp);
        adapter.plugin = plugin;
        adapter.ssr_auth = auth;
        Ok(adapter)
    }

    fn with_cipher(
        name: String,
        server: String,
        port: u16,
        proxy_type: ProxyType,
        cipher: ShadowsocksCipher,
        udp: bool,
    ) -> Self {
        Self {
            name,
            server,
            port,
            proxy_type,
            cipher,
            udp,
            udp_transport: ShadowsocksUdpTransport::Datagram,
            plugin: None,
            ssr_auth: None,
            delays: DelayStore::new(),
        }
    }

    async fn connect_stream(
        &self,
        target: &SocksAddr,
        ctx: &DialContext,
    ) -> io::Result<BoxedStream> {
        let (stream, peer) = match &self.plugin {
            Some(ShadowsocksPlugin::WebSocket(plugin)) => {
                let context;
                let ctx = if plugin.mux {
                    context = ctx.without_brutal_socket();
                    context.as_ref()
                } else {
                    ctx
                };
                let tls = plugin.tls_for_connection().await?;
                let stream = dial_server_stream(
                    &self.server,
                    self.port,
                    tls.as_deref().map(StreamTls::from),
                    &plugin.network,
                    ctx,
                )
                .await?;
                let peer = stream.as_ref().remote_ip();
                (stream, peer)
            }
            Some(ShadowsocksPlugin::Tls(plugin)) => {
                plugin.dial(&self.server, self.port, ctx).await?
            }
            Some(ShadowsocksPlugin::Kcptun(plugin)) => {
                plugin.open(&self.server, self.port, ctx).await?
            }
            _ => dial_server_transport(&self.server, self.port, None, false, ctx).await?,
        };
        let mut stream: BoxedStream = match &self.plugin {
            Some(ShadowsocksPlugin::WebSocket(plugin)) if plugin.mux => {
                plugin.wrap_mux(stream).await?
            }
            Some(ShadowsocksPlugin::SimpleObfs(obfs)) => obfs.wrap(stream, self.port)?,
            Some(ShadowsocksPlugin::SsrHttp(obfs)) => Box::new(obfs.wrap(stream)),
            Some(ShadowsocksPlugin::SsrRandomHead) => {
                Box::new(ssr_random_head::connect(stream).await?)
            }
            Some(ShadowsocksPlugin::SsrTlsTicket(ticket)) => {
                Box::new(ticket.connect(stream).await?)
            }
            Some(ShadowsocksPlugin::Jls(jls)) => jls.connect(stream, ctx).await?.0,
            _ => stream,
        };
        let stream: BoxedStream = match &self.cipher {
            ShadowsocksCipher::Aead {
                kind,
                key,
                identities,
            } => Box::new(SsStream::connect(stream, *kind, key.clone(), identities, target).await?),
            ShadowsocksCipher::Stream(cipher) => {
                if let Some(auth) = &self.ssr_auth {
                    Box::new(auth.connect_encrypted(stream, cipher, target).await?)
                } else {
                    Box::new(cipher.connect(stream, target).await?)
                }
            }
            ShadowsocksCipher::Plain => {
                if let Some(auth) = &self.ssr_auth {
                    Box::new(auth.connect_plain(stream, target).await?)
                } else {
                    stream.write_all(&target.to_bytes()?).await?;
                    stream.flush().await?;
                    stream
                }
            }
        };
        Ok(with_remote_ip(stream, peer))
    }
}

struct ShadowsocksDatagram {
    relay: DatagramRelay,
    cipher: ShadowsocksUdpCipher,
    domain_source_fallback: Option<SocketAddr>,
}

enum ShadowsocksUdpCipher {
    Aead {
        kind: SsCipherKind,
        key: Vec<u8>,
    },
    Stream(LegacyCipher),
    Ss2022(Box<Ss2022Udp>),
    SsrAuth {
        cipher: Option<LegacyCipher>,
        auth: Arc<SsrAuth>,
    },
    Plain,
}

impl DatagramSocket for UotClient<BoxedStream> {
    fn send_to<'a>(
        &'a self,
        payload: &'a [u8],
        target: SocketAddr,
    ) -> BoxFuture<'a, io::Result<usize>> {
        Box::pin(UotClient::send_to(self, payload, target))
    }

    fn recv_from<'a>(
        &'a self,
        buffer: &'a mut [u8],
    ) -> BoxFuture<'a, io::Result<(usize, SocketAddr)>> {
        Box::pin(UotClient::recv_from(self, buffer))
    }
}

impl DatagramSocket for ShadowsocksDatagram {
    fn recv_buffer_size(&self) -> usize {
        self.relay.socket.recv_buffer_size()
    }

    fn send_to<'a>(
        &'a self,
        payload: &'a [u8],
        target: SocketAddr,
    ) -> BoxFuture<'a, io::Result<usize>> {
        Box::pin(async move {
            let target = SocksAddr::from_socket_addr(target);
            let packet = match &self.cipher {
                ShadowsocksUdpCipher::Aead { kind, key } => {
                    shadowsocks::encrypt_udp_packet(*kind, key, &target, payload)?
                }
                ShadowsocksUdpCipher::Stream(cipher) => cipher.encrypt_udp(&target, payload)?,
                ShadowsocksUdpCipher::Ss2022(session) => session.encrypt(&target, payload)?,
                ShadowsocksUdpCipher::SsrAuth { cipher, auth } => {
                    let mut packet = target.to_bytes()?;
                    packet.extend_from_slice(payload);
                    auth.encode_udp(&mut packet);
                    match cipher {
                        Some(cipher) => cipher.encrypt_udp_bytes(&packet)?,
                        None => packet,
                    }
                }
                ShadowsocksUdpCipher::Plain => {
                    let mut packet = target.to_bytes()?;
                    packet.extend_from_slice(payload);
                    packet
                }
            };
            self.relay.send(&packet).await?;
            Ok(payload.len())
        })
    }

    fn recv_from<'a>(
        &'a self,
        buffer: &'a mut [u8],
    ) -> BoxFuture<'a, io::Result<(usize, SocketAddr)>> {
        Box::pin(async move {
            let size = self.relay.recv(buffer).await?;
            let (source, payload_len) = match &self.cipher {
                ShadowsocksUdpCipher::Aead { kind, key } => {
                    let (source, payload) =
                        shadowsocks::decrypt_udp_packet(*kind, key, &buffer[..size])?;
                    buffer[..payload.len()].copy_from_slice(&payload);
                    (source, payload.len())
                }
                ShadowsocksUdpCipher::Stream(cipher) => {
                    let body = cipher.decrypt_udp_in_place(&mut buffer[..size])?;
                    let body_start = size - body.len();
                    unpack_shadowsocks_datagram(buffer, body_start..size)?
                }
                ShadowsocksUdpCipher::Ss2022(session) => {
                    let (source, payload) = session.decrypt(&buffer[..size])?;
                    buffer[..payload.len()].copy_from_slice(&payload);
                    (source, payload.len())
                }
                ShadowsocksUdpCipher::SsrAuth { cipher, auth } => {
                    let body = if let Some(cipher) = cipher {
                        cipher.decrypt_udp_in_place(&mut buffer[..size])?
                    } else {
                        &mut buffer[..size]
                    };
                    let start = size - body.len();
                    let end = start + auth.decode_udp(body)?.len();
                    unpack_shadowsocks_datagram(buffer, start..end)?
                }
                ShadowsocksUdpCipher::Plain => unpack_shadowsocks_datagram(buffer, 0..size)?,
            };
            if let Some(initial) = self.domain_source_fallback {
                return Ok((payload_len, source.sing_udp_source(initial)?));
            }
            // SSR accepts only binary IP sources.
            let source = source.to_socket_addr().ok_or_else(|| {
                io::Error::new(io::ErrorKind::InvalidData, "invalid Shadowsocks UDP source")
            })?;
            Ok((
                payload_len,
                SocketAddr::new(source.ip().to_canonical(), source.port()),
            ))
        })
    }
}

fn unpack_shadowsocks_datagram(
    buffer: &mut [u8],
    body: std::ops::Range<usize>,
) -> io::Result<(SocksAddr, usize)> {
    let (source, addr_len) = SocksAddr::decode_slice(&buffer[body.clone()])?;
    let payload = body.start + addr_len..body.end;
    let payload_len = payload.len();
    buffer.copy_within(payload, 0);
    Ok((source, payload_len))
}

impl ProxyAdapter for ShadowsocksAdapter {
    fn name(&self) -> &str {
        &self.name
    }
    fn proxy_type(&self) -> ProxyType {
        self.proxy_type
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
            let target = metadata_to_socks_addr(metadata)?;
            self.connect_stream(&target, ctx).await
        })
    }
    fn dial_datagram<'a>(
        &'a self,
        metadata: &'a Metadata,
        ctx: &'a DialContext,
    ) -> BoxFuture<'a, io::Result<TrackedDatagram>> {
        Box::pin(async move {
            let resolution = UdpResolution::Main(ctx.ip_preference);
            let target = resolution.resolve(&ctx.resolver, metadata).await?;
            let socket: Box<dyn DatagramSocket> = match self.udp_transport {
                ShadowsocksUdpTransport::Stream(version) => {
                    let stream = self.connect_stream(&version.destination(), ctx).await?;
                    Box::new(UotClient::connect(stream, version, target).await?)
                }
                ShadowsocksUdpTransport::Datagram => {
                    let ip = ctx
                        .resolver
                        .resolve_proxy_host(&self.server, None)
                        .await
                        .map_err(io::Error::other)?
                        .choose_ip(IpFamily::V4)
                        .ok_or_else(|| {
                            io::Error::other("Shadowsocks UDP relay server did not resolve")
                        })?;
                    let relay =
                        DatagramRelay::bind(SocketAddr::new(ip.to_canonical(), self.port), ctx)
                            .await?;
                    let auth = self.ssr_auth.as_ref().filter(|auth| auth.has_udp_auth());
                    let cipher = match (&self.cipher, auth) {
                        (ShadowsocksCipher::Stream(cipher), Some(auth)) => {
                            ShadowsocksUdpCipher::SsrAuth {
                                cipher: Some(cipher.clone()),
                                auth: auth.clone(),
                            }
                        }
                        (ShadowsocksCipher::Plain, Some(auth)) => ShadowsocksUdpCipher::SsrAuth {
                            cipher: None,
                            auth: auth.clone(),
                        },
                        (
                            ShadowsocksCipher::Aead {
                                kind,
                                key,
                                identities,
                            },
                            _,
                        ) if kind.is_ss2022() => ShadowsocksUdpCipher::Ss2022(Box::new(
                            Ss2022Udp::new(*kind, key, identities)?,
                        )),
                        (ShadowsocksCipher::Aead { kind, key, .. }, _) => {
                            ShadowsocksUdpCipher::Aead {
                                kind: *kind,
                                key: key.clone(),
                            }
                        }
                        (ShadowsocksCipher::Stream(cipher), None) => {
                            ShadowsocksUdpCipher::Stream(cipher.clone())
                        }
                        (ShadowsocksCipher::Plain, None) => ShadowsocksUdpCipher::Plain,
                    };
                    Box::new(ShadowsocksDatagram {
                        relay,
                        cipher,
                        // Only native Shadowsocks uses sing's packet reader.
                        domain_source_fallback: (self.proxy_type == ProxyType::Shadowsocks)
                            .then_some(target),
                    })
                }
            };
            Ok(TrackedDatagram::new(
                self,
                socket,
                target,
                resolution,
                self.server.clone(),
            ))
        })
    }
    fn delay_store(&self) -> Option<&DelayStore> {
        Some(&self.delays)
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use mahoro_common::metadata::Network;
    use mahoro_dns::resolver::{DnsResolver, ResolverConfig};
    use mahoro_net::dialer::Dialer;
    use tokio::net::UdpSocket;
    use tokio::time::timeout;

    use super::*;

    #[tokio::test]
    async fn udp_reply_source_uses_only_the_configured_shadowsocks_relay() -> io::Result<()> {
        let peer = UdpSocket::bind("127.0.0.1:0").await?;
        let other = UdpSocket::bind("127.0.0.1:0").await?;
        let adapter = ShadowsocksAdapter::new(
            "peer".into(),
            "127.0.0.1".into(),
            peer.local_addr()?.port(),
            "none",
            "local",
            true,
        )
        .unwrap();
        let context = DialContext::new(
            Arc::new(Dialer::default()),
            Arc::new(DnsResolver::new(ResolverConfig::default())),
        );
        let first = SocketAddr::from(([127, 0, 0, 1], 53));
        let second = SocketAddr::from(([127, 0, 0, 2], 5353));
        let target = Metadata {
            network: Network::Udp,
            dst_ip: Some(first.ip()),
            dst_port: first.port(),
            ..Default::default()
        };
        let association = adapter.dial_datagram(&target, &context).await?;
        let socket = association.socket;
        let mut buf = [0; 128];
        let deadline = Duration::from_secs(2);
        socket.send_to(b"a", first).await?;
        let (_, relay) = timeout(deadline, peer.recv_from(&mut buf)).await??;
        socket.send_to(b"b", second).await?;
        let (_, reused) = timeout(deadline, peer.recv_from(&mut buf)).await??;
        assert_eq!(reused, relay);

        let mut frame = SocksAddr::Domain(second.ip().to_string(), second.port()).to_bytes()?;
        frame.extend_from_slice(b"other");
        other.send_to(&frame, relay).await?;
        frame.truncate(frame.len() - 5);
        frame.extend_from_slice(b"valid");
        peer.send_to(&frame, relay).await?;
        let (size, source) = timeout(deadline, socket.recv_from(&mut buf)).await??;
        assert_eq!(source, second);
        assert_eq!(&buf[..size], b"valid");

        peer.send_to(b"\x03\x09short", relay).await?;
        assert_eq!(
            timeout(deadline, socket.recv_from(&mut buf))
                .await?
                .unwrap_err()
                .kind(),
            io::ErrorKind::UnexpectedEof
        );
        Ok(())
    }
}
