use std::io;
use std::net::SocketAddr;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use mahoro_common::bandwidth::parse_bandwidth;
use mahoro_core::config::{Hysteria2Masquerade, NamedProxyConfig};
use mahoro_inbound::CurrentTunnel;
use mahoro_transport::hysteria::PATH_MTU_DISCOVERY_AVAILABLE;
use mahoro_transport::hysteria2::{Server, ServerOptions, UdpOptions};
use quinn_jls::{TransportConfig, VarInt, congestion::BbrProfile};
use tokio::net::UdpSocket;
use tokio::sync::{mpsc, oneshot, watch};
use tokio::task::{JoinHandle, JoinSet};

use super::{Live, route, tls};

mod realm;

pub(super) fn spawn(
    socket: UdpSocket,
    config: Arc<NamedProxyConfig>,
    live: watch::Receiver<Arc<Live>>,
    home: &Path,
    roots: &[String],
) -> io::Result<(JoinHandle<()>, oneshot::Sender<()>)> {
    let options = config
        .hysteria2
        .as_ref()
        .expect("Hysteria 2 listener options");
    let default_alpn = ["h3".to_owned()];
    let alpn = options
        .alpn
        .as_deref()
        .filter(|values| !values.is_empty())
        .unwrap_or(&default_alpn);
    let (tls, reload) = tls::load_quic(home, &config.tls, alpn, false).map_err(io::Error::other)?;
    let obfuscation = options.obfuscation().map_err(io::Error::other)?;
    let local = socket.local_addr()?;
    // Keep the raw uint64 options for config comparisons. At bind time sing-quic
    // fills each zero window independently and QUIC limits its advertised size.
    let window = |value: u64, default| {
        VarInt::from_u64(if value == 0 { default } else { value }).unwrap_or(VarInt::MAX)
    };
    let initial_stream = window(options.initial_stream_window, 8 << 20);
    let initial_connection = window(options.initial_connection_window, 20 << 20);
    let max_stream = window(options.max_stream_window, 8 << 20);
    let max_connection = window(options.max_connection_window, 20 << 20);
    let mut transport = TransportConfig::default();
    // sing-quic accepts HTTP/3 requests and TCP streams independently. Use
    // sparse stream tracking for its full 2^60 credit. The DATAGRAM frame limit
    // comes from quic-go's wire.MaxDatagramSize, separate from udp-mtu.
    transport
        .unlimited_bidi_streams()
        .max_datagram_frame_size(VarInt::from_u32(16_383))
        .stream_receive_window(initial_stream)
        .receive_window(initial_connection)
        .receive_window_autotune(
            initial_stream.max(max_stream),
            initial_connection.max(max_connection),
        )
        .keep_alive_interval(Some(Duration::from_secs(10)))
        .max_idle_timeout(Some(VarInt::from_u32(30_000).into()));
    if !PATH_MTU_DISCOVERY_AVAILABLE {
        transport.mtu_discovery_config(None);
    }
    let masquerade = match options.masquerade().map_err(io::Error::other)? {
        Some(Hysteria2Masquerade::Files(path)) => {
            Some(mahoro_inbound::hysteria2::file_masquerade(path))
        }
        Some(Hysteria2Masquerade::Upstream(url)) => {
            let live = live.clone();
            Some(mahoro_inbound::hysteria2::reverse_masquerade(
                url,
                move || live.borrow().running.tunnel.clone(),
            )?)
        }
        None => None,
    };
    let server_options = ServerOptions {
        transport,
        obfuscation,
        send_bps: parse_bandwidth(&options.up),
        receive_bps: parse_bandwidth(&options.down),
        ignore_client_bandwidth: options.ignore_client_bandwidth,
        congestion_window: options.cwnd,
        bbr_profile: BbrProfile::from_name(&options.bbr_profile),
        udp: Some(UdpOptions {
            mtu: usize::try_from(options.udp_mtu).unwrap_or_default(),
            idle_timeout: Duration::from_secs(300),
        }),
        masquerade,
    };
    let users = config.users.as_deref().unwrap_or_default();
    let (server, realm) = if options.realm.enabled {
        let options = &options.realm;
        let (control, reload) = realm::control(
            options,
            live.clone(),
            home,
            roots,
            server_options.obfuscation.as_ref(),
        )?;
        let (server, socket) = Server::bind_realm(socket, tls, server_options, users)?;
        let listener = realm::Listener::new(
            config.listener.name.clone(),
            socket,
            local,
            control,
            options.stun_servers.clone(),
            live.clone(),
        );
        (server, Some((listener, reload)))
    } else {
        (Server::bind(socket, tls, server_options, users)?, None)
    };
    let (stop, closing) = oneshot::channel();
    let task = tokio::spawn(async move {
        let _reload = reload;
        let realm = realm.map(|(listener, reload)| {
            let (stop, closing) = oneshot::channel();
            let task = tokio::spawn(async move {
                let _reload = reload;
                listener.run(closing).await;
            });
            (stop, task)
        });
        serve(server, local, config, live, closing).await;
        if let Some((stop, task)) = realm {
            let _ = stop.send(());
            let _ = task.await;
        }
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
    let current_tunnel: CurrentTunnel = Arc::new(move || live.borrow().running.tunnel.clone());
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
                let tunnel = current_tunnel();
                let current_tunnel = current_tunnel.clone();
                tasks.spawn(async move {
                    let _ = mahoro_inbound::hysteria2::handle_request(
                        request, local, route(&config), config.mux, tunnel, current_tunnel,
                    ).await;
                });
            }
        }
    }
    server.close_and_release().await;
    tasks.shutdown().await;
}
