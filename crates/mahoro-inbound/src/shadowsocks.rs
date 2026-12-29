//! Shadowsocks AEAD, Shadowsocks 2022 and plaintext proxy listeners.

use std::borrow::Cow;
use std::io;
use std::sync::Arc;

use mahoro_common::metadata::InboundType;
use mahoro_core::config::NamedShadowsocks;
use mahoro_core::tunnel::Tunnel;
use mahoro_transport::shadowsocks::embedded::EmbeddedCipher;
use mahoro_transport::shadowsocks::shadowstream::LegacyCipher;
use mahoro_transport::shadowsocks::{
    Ss2022TcpServer, Ss2022UdpServer, SsCipherKind, SsStream, decrypt_udp_packet,
    evp_bytes_to_key_md5,
};
use mahoro_transport::simple_obfs::{self, SimpleObfsMode};
use mahoro_transport::sing_mux::{MuxOptions, MuxStream};
use mahoro_transport::socks5::SocksAddr;
use tokio::net::UdpSocket;

use crate::socks::socks_addr_to_metadata;
use crate::trojan::relay_sing_tcp_with_routes;
use crate::udp::{UdpIngress, UdpReplyFormat, UdpSessions};
use crate::{CurrentTunnel, ProxyConnection, ProxyRoute};

pub struct ShadowsocksService {
    protocol: Protocol,
    users: Vec<String>,
    obfs: Option<SimpleObfsMode>,
    mux: MuxOptions,
    current_tunnel: Option<CurrentTunnel>,
}

enum Protocol {
    Plain {
        embedded: bool,
    },
    Stream(Arc<LegacyCipher>),
    Aead {
        cipher: SsCipherKind,
        keys: Vec<Arc<[u8]>>,
    },
    EmbeddedAead {
        cipher: SsCipherKind,
        key: Arc<[u8]>,
    },
    Aead2022 {
        tcp: Ss2022TcpServer,
        udp: Box<Ss2022UdpServer>,
    },
}

impl ShadowsocksService {
    pub fn new(options: &NamedShadowsocks) -> Result<Self, String> {
        let mut keys = Vec::new();
        let mut users = Vec::new();
        let protocol = if let Some(cipher) = options.cipher.filter(|cipher| cipher.is_ss2022()) {
            let service = Ss2022TcpServer::new(
                cipher,
                &options.password,
                options.users.iter().map(|(_, password)| password.as_str()),
            )?;
            users.extend(options.users.iter().map(|(name, _)| name.clone()));
            let udp = Box::new(service.udp_server());
            Protocol::Aead2022 { tcp: service, udp }
        } else if let Some(cipher) = options.cipher {
            let derive = |password: &[u8]| {
                if password.is_empty() {
                    return Err("shadowsocks: missing password".to_owned());
                }
                Ok(Arc::from(evp_bytes_to_key_md5(password, cipher.key_len())))
            };
            if options.users.is_empty() {
                keys.push(derive(&options.password)?);
            } else {
                if !options.password.is_empty() {
                    return Err(format!(
                        "shadowsocks: password must be empty when users is set for method: {}",
                        options.method
                    ));
                }
                for (name, password) in &options.users {
                    keys.push(derive(password.as_bytes())?);
                    users.push(name.clone());
                }
            }
            Protocol::Aead { cipher, keys }
        } else {
            if !options.users.is_empty() {
                return Err(format!(
                    "shadowsocks: users is not supported for method: {}",
                    options.method
                ));
            }
            let embedded = if let Some(cipher) = options.embedded_aead {
                EmbeddedCipher::Aead(
                    cipher,
                    evp_bytes_to_key_md5(&options.password, cipher.key_len()),
                )
            } else if options.method == "none" {
                EmbeddedCipher::Plain
            } else {
                EmbeddedCipher::pick(&options.method, &[], &options.password)
                    .map_err(|_| "cipher not supported".to_owned())?
            };
            match embedded {
                EmbeddedCipher::Plain => Protocol::Plain {
                    embedded: options.method != "none",
                },
                EmbeddedCipher::Legacy(cipher) => Protocol::Stream(Arc::new(cipher)),
                EmbeddedCipher::Aead(cipher, key) => Protocol::EmbeddedAead {
                    cipher,
                    key: key.into(),
                },
            }
        };
        let obfs = options
            .simple_obfs
            .as_deref()
            .map(|mode| {
                SimpleObfsMode::parse(mode)
                    .ok_or_else(|| format!("unsupported simple obfs mode: {mode}"))
            })
            .transpose()?;
        Ok(Self {
            protocol,
            users,
            obfs,
            mux: MuxOptions::default(),
            current_tunnel: None,
        })
    }

    pub fn with_mux(mut self, mux: MuxOptions) -> Self {
        self.mux = mux;
        self
    }

    pub fn with_current_tunnel(mut self, current_tunnel: CurrentTunnel) -> Self {
        self.current_tunnel = Some(current_tunnel);
        self
    }

    pub fn uses_shared_udp_sessions(&self) -> bool {
        matches!(
            self.protocol,
            Protocol::Stream(_)
                | Protocol::EmbeddedAead { .. }
                | Protocol::Plain { embedded: true }
        )
    }

    pub async fn handle_tcp(
        &self,
        mut stream: impl MuxStream,
        connection: ProxyConnection,
        route: ProxyRoute<'_>,
        tunnel: Arc<Tunnel>,
        transport_user: &str,
    ) -> io::Result<()> {
        self.handle_tcp_inner(&mut stream, connection, route, tunnel, transport_user)
            .await
    }

    async fn handle_tcp_inner(
        &self,
        stream: &mut dyn MuxStream,
        connection: ProxyConnection,
        route: ProxyRoute<'_>,
        tunnel: Arc<Tunnel>,
        transport_user: &str,
    ) -> io::Result<()> {
        let mut http;
        let mut tls;
        let mut stream: &mut dyn MuxStream = match self.obfs {
            Some(SimpleObfsMode::Http) => {
                http = simple_obfs::http::server(stream).await?;
                &mut http
            }
            Some(SimpleObfsMode::Tls) => {
                tls = simple_obfs::tls::TlsObfs::server(stream);
                &mut tls
            }
            None => stream,
        };
        let mut encrypted;
        let mut legacy;
        let (stream, target, user): (&mut dyn MuxStream, _, _) = match &self.protocol {
            Protocol::Aead { cipher, keys } => {
                let (io, target, key) = SsStream::accept_aead(stream, *cipher, keys).await?;
                encrypted = io;
                let user = self.users.get(key).map_or(transport_user, String::as_str);
                (&mut encrypted, target, user)
            }
            Protocol::EmbeddedAead { cipher, key } => {
                let (io, target) = SsStream::accept_embedded(stream, *cipher, key).await?;
                encrypted = io;
                (&mut encrypted, target, transport_user)
            }
            Protocol::Aead2022 { tcp, .. } => {
                let (io, target, user) = tcp.accept(stream).await?;
                encrypted = io;
                let user = user.map_or(transport_user, |index| self.users[index].as_str());
                (&mut encrypted, target, user)
            }
            Protocol::Plain { .. } => {
                let target = SocksAddr::read_async(&mut stream).await?;
                (stream, target, transport_user)
            }
            Protocol::Stream(cipher) => {
                let (io, target) = cipher.accept(stream).await?;
                legacy = io;
                (&mut legacy, target, transport_user)
            }
        };
        let mut metadata = socks_addr_to_metadata(
            &target,
            InboundType::Shadowsocks,
            connection.peer,
            connection.local,
            route.name,
            user.to_owned(),
        );
        metadata.special_proxy = route.proxy.to_owned();
        metadata.special_rules = route.rule.to_owned();
        if !self.uses_shared_udp_sessions() {
            metadata.raw_src_addr = Some(crate::canonical_socket_addr(connection.peer));
            metadata.raw_dst_addr = target.to_socket_addr().map(crate::canonical_socket_addr);
        }
        relay_sing_tcp_with_routes(
            stream,
            metadata,
            self.mux,
            connection,
            tunnel,
            self.current_tunnel.clone(),
        )
        .await
    }

    pub async fn serve_udp(
        &self,
        socket: UdpSocket,
        route: ProxyRoute<'_>,
        sessions: UdpSessions,
        current_tunnel: impl Fn() -> Arc<Tunnel>,
    ) -> io::Result<()> {
        let ss2022 = match &self.protocol {
            Protocol::Aead2022 { udp, .. } => Some(udp.as_ref()),
            _ => None,
        };
        sessions
            .serve_decoded_datagrams(socket, ss2022, |_, packet| {
                let (target, payload, user, format) = match &self.protocol {
                    Protocol::Aead { cipher, keys } => {
                        let (index, target, payload) =
                            keys.iter().enumerate().find_map(|(index, key)| {
                                let (target, payload) =
                                    decrypt_udp_packet(*cipher, key, packet).ok()?;
                                Some((index, target, payload))
                            })?;
                        (
                            target,
                            Cow::Owned(payload),
                            self.users.get(index).cloned().unwrap_or_default(),
                            UdpReplyFormat::ShadowsocksAead {
                                cipher: *cipher,
                                key: keys[index].clone(),
                                pin_reply: true,
                            },
                        )
                    }
                    Protocol::EmbeddedAead { cipher, key } => {
                        let (target, payload) = decrypt_udp_packet(*cipher, key, packet).ok()?;
                        (
                            target,
                            Cow::Owned(payload),
                            String::new(),
                            UdpReplyFormat::ShadowsocksAead {
                                cipher: *cipher,
                                key: key.clone(),
                                pin_reply: false,
                            },
                        )
                    }
                    Protocol::Plain { embedded } => {
                        let (target, end) = SocksAddr::decode_slice(packet).ok()?;
                        (
                            target,
                            Cow::Borrowed(&packet[end..]),
                            String::new(),
                            UdpReplyFormat::ShadowsocksPlain {
                                pin_reply: !embedded,
                            },
                        )
                    }
                    Protocol::Stream(cipher) => {
                        let packet = cipher.decrypt_udp_in_place(packet).ok()?;
                        let (target, end) = SocksAddr::decode_slice(packet).ok()?;
                        (
                            target,
                            Cow::Borrowed(&packet[end..]),
                            String::new(),
                            UdpReplyFormat::ShadowsocksStream(cipher.clone()),
                        )
                    }
                    Protocol::Aead2022 { udp, .. } => {
                        let packet = udp.decode(packet).ok()?;
                        let user = packet
                            .user
                            .map(|index| self.users[index].clone())
                            .unwrap_or_default();
                        (
                            packet.target,
                            Cow::Owned(packet.payload),
                            user,
                            UdpReplyFormat::Shadowsocks2022(packet.reply),
                        )
                    }
                };
                Some((
                    UdpIngress {
                        target,
                        payload,
                        inbound_type: InboundType::Shadowsocks,
                        name: route.name.to_owned(),
                        user,
                        proxy: route.proxy.to_owned(),
                        rule: route.rule.to_owned(),
                        tunnel: current_tunnel(),
                    },
                    format,
                ))
            })
            .await
    }
}
