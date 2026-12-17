//! Named AnyTLS inbound authentication and stream routing.

use std::collections::HashMap;
use std::io;
use std::sync::Arc;

use mahoro_common::metadata::InboundType;
use mahoro_transport::anytls::{self, DEFAULT_PADDING_SCHEME, PaddingScheme};
use mahoro_transport::sing_mux::MuxOptions;
use mahoro_transport::socks5::SocksAddr;
use sha2::{Digest, Sha256};
use tokio::io::{AsyncRead, AsyncWrite};

use crate::socks::socks_addr_to_metadata;
use crate::trojan::relay_sing_tcp_with_routes;
use crate::{CurrentTunnel, ProxyConnection, ProxyRoute};

pub struct AnyTlsService {
    users: HashMap<[u8; 32], Arc<str>>,
    padding: Arc<PaddingScheme>,
}

impl AnyTlsService {
    pub fn new(users: &[(String, String)], padding: &str) -> Result<Self, String> {
        let scheme = if padding.is_empty() {
            DEFAULT_PADDING_SCHEME
        } else {
            padding.as_bytes()
        };
        let padding = PaddingScheme::parse(scheme)
            .map_err(|_| "incorrect padding scheme format".to_owned())?;
        Ok(Self {
            users: users
                .iter()
                .map(|(user, password)| {
                    (
                        Sha256::digest(password.as_bytes()).into(),
                        Arc::from(user.as_str()),
                    )
                })
                .collect(),
            padding: Arc::new(padding),
        })
    }

    pub async fn handle(
        &self,
        mut io: impl AsyncRead + AsyncWrite + Unpin + Send,
        connection: ProxyConnection,
        route: ProxyRoute<'_>,
        current_tunnel: CurrentTunnel,
    ) -> io::Result<()> {
        self.handle_inner(&mut io, connection, route, current_tunnel)
            .await
    }

    async fn handle_inner(
        &self,
        io: &mut dyn mahoro_transport::sing_mux::MuxStream,
        connection: ProxyConnection,
        route: ProxyRoute<'_>,
        current_tunnel: CurrentTunnel,
    ) -> io::Result<()> {
        let (name, rule, proxy) = (
            route.name.to_owned(),
            route.rule.to_owned(),
            route.proxy.to_owned(),
        );
        anytls::serve(
            io,
            self.padding.clone(),
            |digest| self.users.get(digest).cloned(),
            move |user, mut stream| {
                let (name, rule, proxy) = (name.clone(), rule.clone(), proxy.clone());
                let (connection, current_tunnel) = (connection.clone(), current_tunnel.clone());
                async move {
                    let Ok(target) = SocksAddr::read_async(&mut stream).await else {
                        return;
                    };
                    // Mihomo acknowledges the stream as soon as it has read the destination.
                    if stream.report_open(Ok(())).await.is_err() {
                        return;
                    }
                    let mut metadata = socks_addr_to_metadata(
                        &target,
                        InboundType::AnyTls,
                        connection.peer,
                        connection.local,
                        &name,
                        user.to_string(),
                    );
                    metadata.special_rules = rule;
                    metadata.special_proxy = proxy;
                    let _ = relay_sing_tcp_with_routes(
                        &mut stream,
                        metadata,
                        MuxOptions::default(),
                        connection,
                        current_tunnel(),
                        Some(current_tunnel),
                    )
                    .await;
                }
            },
        )
        .await
    }
}
