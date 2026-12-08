//! Classic Shadowsocks AEAD and plaintext proxy listeners.

use std::borrow::Cow;
use std::io;
use std::net::SocketAddr;
use std::sync::Arc;

use mahoro_common::metadata::InboundType;
use mahoro_core::config::NamedShadowsocks;
use mahoro_core::tunnel::Tunnel;
use mahoro_transport::shadowsocks::{SsCipherKind, SsStream, decrypt_udp_packet};
use mahoro_transport::sing_mux::MuxStream;
use mahoro_transport::socks5::SocksAddr;
use tokio::net::UdpSocket;

use crate::ProxyRoute;
use crate::socks::socks_addr_to_metadata;
use crate::trojan::relay_sing_tcp;
use crate::udp::{UdpIngress, UdpReplyFormat, UdpSessions};

pub struct ShadowsocksService {
    cipher: Option<SsCipherKind>,
    keys: Vec<Arc<[u8]>>,
    users: Vec<String>,
}

impl ShadowsocksService {
    pub fn new(options: &NamedShadowsocks) -> Result<Self, String> {
        let mut keys = Vec::new();
        let mut users = Vec::new();
        if let Some(cipher) = options.cipher {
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
        }
        Ok(Self {
            cipher: options.cipher,
            keys,
            users,
        })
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
        let (stream, target, user): (&mut dyn MuxStream, _, _) = match self.cipher {
            Some(cipher) => {
                let (io, target, key) = SsStream::accept_aead(stream, cipher, &self.keys).await?;
                encrypted = io;
                (&mut encrypted, target, self.users[key].clone())
            }
            None => {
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
                let (target, payload, user, cipher) = if let Some(cipher) = self.cipher {
                    let (index, target, payload) =
                        self.keys.iter().enumerate().find_map(|(index, key)| {
                            let (target, payload) = decrypt_udp_packet(cipher, key, packet).ok()?;
                            Some((index, target, payload))
                        })?;
                    (
                        target,
                        Cow::Owned(payload),
                        self.users[index].clone(),
                        Some((cipher, self.keys[index].clone())),
                    )
                } else {
                    let (target, end) = SocksAddr::decode_slice(packet).ok()?;
                    (target, Cow::Borrowed(&packet[end..]), String::new(), None)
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
                    UdpReplyFormat::Shadowsocks(cipher),
                ))
            })
            .await
    }
}
