use std::io;
use std::net::SocketAddr;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use mahoro_core::config::{Hysteria2Masquerade, NamedProxyConfig};
use mahoro_transport::hysteria::PATH_MTU_DISCOVERY_AVAILABLE;
use mahoro_transport::hysteria2::{Server, ServerOptions, UdpOptions};
use quinn_jls::{TransportConfig, VarInt, congestion::BbrProfile};
use tokio::net::UdpSocket;
use tokio::sync::{mpsc, oneshot, watch};
use tokio::task::{JoinHandle, JoinSet};

use super::{Live, route, tls};

pub(super) fn spawn(
    socket: UdpSocket,
    config: Arc<NamedProxyConfig>,
    live: watch::Receiver<Arc<Live>>,
    home: &Path,
) -> io::Result<(JoinHandle<()>, oneshot::Sender<()>)> {
    let options = config
        .hysteria2
        .as_ref()
        .expect("Hysteria 2 listener options");
    let (tls, reload) =
        tls::load_quic(home, &config.tls, &options.alpn).map_err(io::Error::other)?;
    let local = socket.local_addr()?;
    let varint = |value| VarInt::try_from(value).map_err(io::Error::other);
    let mut transport = TransportConfig::default();
    transport
        .stream_receive_window(varint(options.initial_stream_window)?)
        .receive_window(varint(options.initial_connection_window)?)
        .receive_window_autotune(
            varint(options.initial_stream_window.max(options.max_stream_window))?,
            varint(
                options
                    .initial_connection_window
                    .max(options.max_connection_window),
            )?,
        )
        .keep_alive_interval(Some(Duration::from_secs(10)))
        .max_idle_timeout(Some(VarInt::from_u32(30_000).into()));
    if !PATH_MTU_DISCOVERY_AVAILABLE {
        transport.mtu_discovery_config(None);
    }
    let masquerade = match &options.masquerade {
        Some(Hysteria2Masquerade::Files(path)) => {
            Some(mahoro_inbound::hysteria2::file_masquerade(path.clone()))
        }
        Some(Hysteria2Masquerade::Upstream(url)) => {
            let live = live.clone();
            Some(mahoro_inbound::hysteria2::reverse_masquerade(
                url.clone(),
                move || live.borrow().running.tunnel.clone(),
            )?)
        }
        None => None,
    };
    let server = Server::bind(
        socket,
        tls,
        ServerOptions {
            transport,
            obfuscation: options.obfuscation.clone(),
            send_bps: options.send_bps,
            receive_bps: options.receive_bps,
            ignore_client_bandwidth: options.ignore_client_bandwidth,
            congestion_window: options.cwnd,
            bbr_profile: BbrProfile::from_name(&options.bbr_profile),
            udp: Some(UdpOptions {
                mtu: options.udp_mtu,
                idle_timeout: Duration::from_secs(300),
            }),
            masquerade,
        },
        config.users.as_deref().unwrap_or_default(),
    )?;
    let (stop, closing) = oneshot::channel();
    let task = tokio::spawn(async move {
        let _reload = reload;
        serve(server, local, config, live, closing).await;
    });
    Ok((task, stop))
}

async fn serve(
    server: Server,
    local: SocketAddr,
    config: Arc<NamedProxyConfig>,
    live: watch::Receiver<Arc<Live>>,
    mut closing: oneshot::Receiver<()>,
) {
    let mut tasks = JoinSet::new();
    let (sender, mut requests) = mpsc::channel(64);
    loop {
        tokio::select! {
            biased;
            _ = &mut closing => break,
            _ = tasks.join_next(), if !tasks.is_empty() => {},
            incoming = server.accept() => {
                let Some(incoming) = incoming else { break };
                let sender = sender.clone();
                tasks.spawn(async move { let _ = incoming.run(sender).await; });
            }
            Some(request) = requests.recv() => {
                let config = config.clone();
                let tunnel = live.borrow().running.tunnel.clone();
                tasks.spawn(async move {
                    let _ = mahoro_inbound::hysteria2::handle_request(
                        request, local, route(&config), config.mux, tunnel,
                    ).await;
                });
            }
        }
    }
    server.close().await;
    tasks.shutdown().await;
}
