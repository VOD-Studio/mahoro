use std::borrow::Cow;
use std::io;
use std::net::SocketAddr;
use std::sync::Arc;

use mahoro_common::metadata::{InboundType, Network};
use mahoro_core::inner;
use mahoro_core::tunnel::Tunnel;
use mahoro_core::udp::UDP_QUEUE_CAPACITY;
use mahoro_transport::shadowquic::{
    Association, FALLBACK_IDLE_TIMEOUT, FallbackFlow, FallbackReply, Request,
};
use mahoro_transport::sing_mux::MuxOptions;
use mahoro_transport::socks5::SocksAddr;
use tokio::sync::{Notify, mpsc};
use tokio::time::timeout;

use crate::socks::socks_addr_to_metadata;
use crate::trojan::{DatagramInput, relay_sing_tcp_with_routes, route_datagrams_current};
use crate::{CurrentTunnel, ProxyConnection, ProxyRoute};

pub async fn handle_request(
    request: Request,
    connection: ProxyConnection,
    user: String,
    route: ProxyRoute<'_>,
    mux: MuxOptions,
    current_tunnel: CurrentTunnel,
) -> io::Result<()> {
    let metadata = |target| {
        let mut metadata = socks_addr_to_metadata(
            target,
            InboundType::ShadowQuic,
            connection.peer,
            connection.local,
            route.name,
            user,
        );
        metadata.special_proxy = route.proxy.to_owned();
        metadata.special_rules = route.rule.to_owned();
        metadata.raw_src_addr = Some(crate::canonical_socket_addr(connection.peer));
        metadata
    };
    match request {
        Request::Connect(target, mut stream) => {
            relay_sing_tcp_with_routes(
                &mut stream,
                metadata(&target),
                mux,
                connection,
                current_tunnel(),
                Some(current_tunnel),
            )
            .await
        }
        Request::Associate(datagrams) => {
            let mut metadata = metadata(&SocksAddr::from_socket_addr(connection.local));
            metadata.network = Network::Udp;
            let (replies, mut outgoing) =
                mpsc::channel::<(SocketAddr, Vec<u8>)>(UDP_QUEUE_CAPACITY);
            let write_back = async {
                while let Some((source, payload)) = outgoing.recv().await {
                    datagrams.send_to(&payload, source).await?;
                }
                Ok(())
            };
            tokio::select! {
                result = write_back => result,
                result = route_datagrams_current(
                    ShadowQuicInput(&datagrams), metadata, || Cow::Owned(current_tunnel()), replies,
                ) => result,
            }
        }
    }
}

struct ShadowQuicInput<'a>(&'a Association);

impl DatagramInput for ShadowQuicInput<'_> {
    fn can_reply(&self) -> bool {
        true
    }

    async fn receive(&mut self) -> io::Result<(SocksAddr, Vec<u8>)> {
        let (payload, target) = self.0.recv().await?;
        Ok((target, payload.into()))
    }
}

/// Treat the upstream as an internal UDP session, with normal routing and DNS.
pub async fn forward_fallback(
    mut flow: FallbackFlow,
    target: SocksAddr,
    proxy: &str,
    tunnel: Arc<Tunnel>,
) -> io::Result<()> {
    let expected_upstream = target.to_socket_addr().map(crate::canonical_socket_addr);
    let (outgoing, mut replies) = inner::connect_udp(&tunnel, proxy, FallbackReply::uploaded);
    let activity = Notify::new();
    let upload = async {
        while let Some((payload, reply)) = flow.recv().await {
            outgoing.send(&target, payload, reply)?;
            activity.notify_one();
        }
        Ok(())
    };
    let download = async {
        while let Some((reply, from, payload)) = replies.recv().await {
            if expected_upstream.is_none_or(|address| address == crate::canonical_socket_addr(from))
            {
                activity.notify_one();
                reply.send(payload).await?;
            }
        }
        Ok(())
    };
    let idle = async {
        while timeout(FALLBACK_IDLE_TIMEOUT, activity.notified())
            .await
            .is_ok()
        {}
        Ok(())
    };
    tokio::select! {
        result = upload => result,
        result = download => result,
        result = idle => result,
    }
}
