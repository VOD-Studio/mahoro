use std::borrow::Cow;
use std::io;
use std::sync::Arc;

use mahoro_common::metadata::InboundType;
use mahoro_core::inner;
use mahoro_core::tunnel::Tunnel;
use mahoro_transport::shadowquic::{FALLBACK_IDLE_TIMEOUT, FallbackFlow, FallbackReply, Request};
use mahoro_transport::sing_mux::MuxOptions;
use mahoro_transport::socks5::SocksAddr;
use tokio::sync::Notify;
use tokio::time::timeout;

use crate::quic::relay_udp;
use crate::trojan::relay_sing_tcp_with_routes;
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
        let mut metadata = route.metadata(
            target,
            InboundType::ShadowQuic,
            connection.peer,
            connection.local,
            user,
        );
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
            let datagrams = &datagrams;
            relay_udp(
                metadata(&SocksAddr::from_socket_addr(connection.local)),
                || Cow::Owned(current_tunnel()),
                || datagrams.recv(),
                |payload, source| async move { datagrams.send_to(&payload, source).await },
            )
            .await
        }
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
