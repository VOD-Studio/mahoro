//! Shadowsocks AEAD, Shadowsocks 2022 and plaintext proxy listeners.

use std::borrow::Cow;
use std::io;
use std::net::SocketAddr;
use std::sync::Arc;

use mahoro_common::metadata::InboundType;
use mahoro_core::config::NamedShadowsocks;
use mahoro_core::tunnel::Tunnel;
use mahoro_transport::shadowsocks::{
    Ss2022TcpServer, Ss2022UdpServer, SsCipherKind, SsStream, decrypt_udp_packet,
};
use mahoro_transport::sing_mux::MuxStream;
use mahoro_transport::socks5::SocksAddr;
use tokio::net::UdpSocket;

use crate::ProxyRoute;
use crate::socks::socks_addr_to_metadata;
use crate::trojan::relay_sing_tcp;
use crate::udp::{UdpIngress, UdpReplyFormat, UdpSessions};

pub struct ShadowsocksService {
    protocol: Protocol,
    users: Vec<String>,
}

enum Protocol {
    Plain,
    Aead {
        cipher: SsCipherKind,
        keys: Vec<Arc<[u8]>>,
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
            let derive = |password: &str| {
                if password.is_empty() {
                    return Err("shadowsocks: missing password".to_owned());
                }
                cipher
                    .derive_master_key(password)
                    .map(Arc::from)
                    .map_err(|error| error.to_string())
            };
            if options.users.is_empty() {
                keys.push(derive(&options.password)?);
                users.push(String::new());
            } else {
                if !options.password.is_empty() {
                    return Err(format!(
                        "shadowsocks: password must be empty when users is set for method: {}",
                        options.method
                    ));
                }
                for (name, password) in &options.users {
                    keys.push(derive(password)?);
                    users.push(name.clone());
                }
            }
            Protocol::Aead { cipher, keys }
        } else if options.method != "none" {
            return Err(format!(
                "shadowsocks: unsupported method: {}",
                options.method
            ));
        } else if !options.users.is_empty() {
            return Err(format!(
                "shadowsocks: users is not supported for method: {}",
                options.method
            ));
        } else {
            Protocol::Plain
        };
        Ok(Self { protocol, users })
    }

    pub async fn handle_tcp(
        &self,
        mut stream: impl MuxStream,
        peer: SocketAddr,
        local: SocketAddr,
        route: ProxyRoute<'_>,
        tunnel: Arc<Tunnel>,
    ) -> io::Result<()> {
        let mut encrypted;
        let (stream, target, user): (&mut dyn MuxStream, _, _) = match &self.protocol {
            Protocol::Aead { cipher, keys } => {
                let (io, target, key) = SsStream::accept_aead(stream, *cipher, keys).await?;
                encrypted = io;
                (&mut encrypted, target, self.users[key].clone())
            }
            Protocol::Aead2022 { tcp, .. } => {
                let (io, target, user) = tcp.accept(stream).await?;
                encrypted = io;
                let user = user
                    .map(|index| self.users[index].clone())
                    .unwrap_or_default();
                (&mut encrypted, target, user)
            }
            Protocol::Plain => {
                let target = SocksAddr::read_async(&mut stream).await?;
                (&mut stream, target, String::new())
            }
        };
        let mut metadata = socks_addr_to_metadata(
            &target,
            InboundType::Shadowsocks,
            peer,
            local,
            route.name,
            user,
        );
        metadata.special_proxy = route.proxy.to_owned();
        metadata.special_rules = route.rule.to_owned();
        relay_sing_tcp(stream, metadata, tunnel).await
    }

    pub async fn serve_udp(
        &self,
        socket: UdpSocket,
        route: ProxyRoute<'_>,
        sessions: UdpSessions,
        current_tunnel: impl Fn() -> Arc<Tunnel>,
    ) -> io::Result<()> {
        sessions
            .serve_decoded_datagrams(socket, |_, packet| {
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
                            self.users[index].clone(),
                            UdpReplyFormat::Shadowsocks(Some((*cipher, keys[index].clone()))),
                        )
                    }
                    Protocol::Plain => {
                        let (target, end) = SocksAddr::decode_slice(packet).ok()?;
                        (
                            target,
                            Cow::Borrowed(&packet[end..]),
                            String::new(),
                            UdpReplyFormat::Shadowsocks(None),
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
