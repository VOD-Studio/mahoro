use std::ffi::c_int;
use std::io;
use std::num::NonZeroUsize;
use std::sync::Arc;
use std::time::Duration;

use kcptun_rs::carrier::PacketSession;
use kcptun_rs::packet::PacketEnvelope;
use kcptun_rs::udp::{KcpListener, UdpStreamOptions};
use kcptun_snappy_rs::SnappyIo;
use mahoro_core::config::{KcptunServerOptions, NamedProxyConfig};
use mahoro_inbound::ProxyConnection;
use mahoro_inbound::shadowsocks::ShadowsocksService;
use mahoro_transport::sing_mux::MuxStream;
use mahoro_transport::smux::{self, KcptunOptions, SessionOptions};
use socket2::SockRef;
use tokio::net::UdpSocket;
use tokio::sync::{oneshot, watch};
use tokio::task::{JoinHandle, JoinSet};

use super::{Live, route};

const MAX_CARRIERS: NonZeroUsize = NonZeroUsize::new(1024).unwrap();

pub(super) fn spawn(
    socket: UdpSocket,
    options: KcptunServerOptions,
    service: Arc<ShadowsocksService>,
    config: Arc<NamedProxyConfig>,
    live: watch::Receiver<Arc<Live>>,
) -> io::Result<(JoinHandle<()>, oneshot::Sender<()>)> {
    let KcptunServerOptions {
        key,
        crypt,
        fec,
        mtu,
        send_window,
        receive_window,
        no_delay,
        fast_resend,
        congestion_control,
        ack_no_delay,
        interval_ms,
        send_rate_bytes_per_second,
        sock_buf,
        dscp,
        no_comp,
        smux,
    } = options;
    configure_socket(&socket, sock_buf, dscp);
    let envelope = PacketEnvelope::from_crypt(crypt, &key)
        .ok_or_else(|| io::Error::other("Shadowsocks kcp-tun cipher is unavailable"))?;
    let listener = KcpListener::start(
        socket,
        envelope,
        MAX_CARRIERS,
        UdpStreamOptions {
            update_interval: Duration::from_millis(interval_ms.into()),
            send_rate_bytes_per_second,
            ..UdpStreamOptions::default()
        },
        move |conversation, envelope| {
            let mut session = PacketSession::new_with_receive_window(
                conversation,
                mtu,
                send_window,
                receive_window,
                envelope,
                fec,
            )?;
            session.enable_receive_fec_adaptation();
            session.tune_retransmission(no_delay, interval_ms, fast_resend);
            session.set_ack_no_delay(ack_no_delay);
            session.set_congestion_control(congestion_control);
            Ok(session)
        },
    )?;
    let (stop, stopping) = oneshot::channel();
    let task = tokio::spawn(serve(
        listener, no_comp, smux, service, config, live, stopping,
    ));
    Ok((task, stop))
}

async fn serve(
    mut listener: KcpListener,
    no_comp: bool,
    smux: KcptunOptions,
    service: Arc<ShadowsocksService>,
    config: Arc<NamedProxyConfig>,
    live: watch::Receiver<Arc<Live>>,
    mut stop: oneshot::Receiver<()>,
) {
    let mut connections = JoinSet::new();
    let local = listener.local_addr();
    loop {
        tokio::select! {
            _ = &mut stop => break,
            accepted = listener.accept() => {
                let (stream, peer) = match accepted {
                    Ok(accepted) => accepted,
                    Err(error) => {
                        eprintln!("Listener {} receive err: {error}", config.listener.name);
                        break;
                    }
                };
                // A rejected SMUX session closes only this KCP carrier.
                let Ok(options) = smux.session() else {
                    continue;
                };
                let stream: Box<dyn MuxStream> = if no_comp {
                    Box::new(stream)
                } else {
                    Box::new(SnappyIo::new(stream))
                };
                let connection = ProxyConnection::new(peer, local, None);
                connections.spawn(serve_carrier(
                    stream, options, connection, service.clone(), config.clone(), live.clone(),
                ));
            }
            _ = connections.join_next(), if !connections.is_empty() => {}
        }
    }
    let _ = listener.close().await;
    connections.shutdown().await;
}

async fn serve_carrier(
    stream: Box<dyn MuxStream>,
    options: SessionOptions,
    connection: ProxyConnection,
    service: Arc<ShadowsocksService>,
    config: Arc<NamedProxyConfig>,
    live: watch::Receiver<Arc<Live>>,
) {
    let (_stop_children, stopping) = watch::channel(());
    let _ = smux::serve_with_options(stream, options, move |child| {
        let mut stopping = stopping.clone();
        let connection = connection.clone();
        let service = service.clone();
        let config = config.clone();
        let tunnel = live.borrow().running.tunnel.clone();
        async move {
            tokio::select! {
                _ = stopping.changed() => {},
                _ = service.handle_tcp(child, connection, route(&config), tunnel, "") => {},
            }
        }
    })
    .await;
}

fn configure_socket(socket: &UdpSocket, buffer: c_int, dscp: c_int) {
    let socket = SockRef::from(socket);
    // socket2 casts the argument back to c_int for SO_RCVBUF and SO_SNDBUF.
    let buffer = buffer as usize;
    let _ = socket.set_recv_buffer_size(buffer);
    let _ = socket.set_send_buffer_size(buffer);
    // IPv6 listeners also send IPv4 packets to mapped peers.
    let _ = socket.set_tos_v4(dscp.wrapping_shl(2) as u32);
    #[cfg(any(
        target_os = "android",
        target_os = "dragonfly",
        target_os = "freebsd",
        target_os = "fuchsia",
        target_os = "linux",
        target_os = "macos",
        target_os = "netbsd",
        target_os = "openbsd",
        target_os = "illumos"
    ))]
    let _ = socket.set_tclass_v6(dscp as u32);
}
