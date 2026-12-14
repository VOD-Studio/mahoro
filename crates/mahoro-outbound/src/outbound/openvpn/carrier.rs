use std::future::pending;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use mahoro_dns::resolver::IpFamily;
use mahoro_tun::ip_stack::{IpInput, IpStack, TcpCongestion};
use openvpn_framing_rs::async_client::{AsyncClient, Carrier, ClientEvent};
use openvpn_framing_rs::async_tcp_control::AsyncTcpControl;
use openvpn_framing_rs::async_udp_control::{AsyncUdpControl, ConnectedDatagrams};
use openvpn_framing_rs::client_control::ClientControl;
use openvpn_framing_rs::client_options::Transport;
use openvpn_framing_rs::data_payload::DataPayload;
use openvpn_framing_rs::key_method::ClientRandoms;
use openvpn_framing_rs::negotiation::NegotiationOptions;
use tokio::net::UdpSocket;
use tokio::sync::mpsc;
use tokio::time::{Instant, Interval, MissedTickBehavior, interval_at};
use tokio_util::sync::CancellationToken;

use super::{Config, Link, addresses, closed, dns};
use crate::adapter::{BoxedStream, DatagramSocket, DialContext, PooledDialContext};

const REKEY_TIMEOUT: Duration = Duration::from_secs(30);

pub(super) async fn start(config: Arc<Config>, context: &DialContext) -> io::Result<Arc<Link>> {
    let session = loop {
        let id = rand::random();
        if id != [0; 8] {
            break id;
        }
    };
    let timestamp = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(io::Error::other)?
        .as_secs() as u32;
    let control = ClientControl::new(session, config.protection.clone(), timestamp)?;
    let dial_error =
        |error: io::Error| io::Error::new(error.kind(), format!("connect OpenVPN server: {error}"));
    match config.transport {
        Transport::Tcp => {
            let stream = dial_tcp(&config, context).await.map_err(dial_error)?;
            let carrier = AsyncTcpControl::establish(stream, control).await?;
            negotiate(carrier, config, context).await
        }
        Transport::Udp => {
            let socket = dial_udp(&config, context).await.map_err(dial_error)?;
            let carrier = AsyncUdpControl::establish(socket, control).await?;
            negotiate(carrier, config, context).await
        }
    }
}

async fn dial_tcp(config: &Config, context: &DialContext) -> io::Result<BoxedStream> {
    if let Some(stream) = context.dial_via_proxy(&config.server, config.port).await? {
        return Ok(stream);
    }
    let addresses = addresses(
        context.resolver.proxy_server(),
        &config.server,
        None,
        config.port,
        config.preference,
    )
    .await?;
    let options = config.dial_options(context);
    let stream = if let Some(family) = config.preference.preferred() {
        context
            .dialer
            .dial_tcp_preferred(&addresses, family == IpFamily::V6, Some(&options))
            .await?
    } else {
        context
            .dialer
            .dial_tcp_dual_stack(&addresses, Some(&options))
            .await?
    };
    Ok(Box::new(stream))
}

async fn dial_udp(config: &Config, context: &DialContext) -> io::Result<PacketSocket> {
    let resolver = context.resolver.proxy_server();
    let peer = if let Ok(ip) = config.server.parse::<IpAddr>() {
        SocketAddr::new(ip, config.port)
    } else {
        let addresses = match config.preference.only() {
            Some(family) => {
                resolver
                    .resolve_real_ip_family(&config.server, family)
                    .await
            }
            None => resolver.resolve_real_ip(&config.server).await,
        };
        let preferred = config.preference.preferred().unwrap_or(IpFamily::V4);
        addresses
            .map_err(io::Error::other)?
            .choose_socket_addr(preferred, config.port)
            .ok_or_else(|| {
                io::Error::new(io::ErrorKind::NotFound, "OpenVPN server did not resolve")
            })?
    };
    if let Some(socket) = context.dial_datagram_via_proxy(peer).await? {
        return Ok(PacketSocket::Proxied { socket, peer });
    }
    let options = config.dial_options(context);
    Ok(PacketSocket::Direct(
        context.dialer.connect_udp(peer, Some(&options)).await?,
    ))
}

enum PacketSocket {
    Direct(UdpSocket),
    Proxied {
        socket: Box<dyn DatagramSocket>,
        peer: SocketAddr,
    },
}

impl ConnectedDatagrams for PacketSocket {
    async fn receive(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        match self {
            Self::Direct(socket) => socket.recv(buffer).await,
            Self::Proxied { socket, peer } => loop {
                let (size, source) = socket.recv_from(buffer).await?;
                if source == *peer {
                    return Ok(size);
                }
            },
        }
    }

    async fn send(&mut self, packet: &[u8]) -> io::Result<usize> {
        match self {
            Self::Direct(socket) => socket.send(packet).await,
            Self::Proxied { socket, peer } => socket.send_to(packet, *peer).await,
        }
    }
}

async fn negotiate(
    carrier: impl Carrier + 'static,
    config: Arc<Config>,
    context: &DialContext,
) -> io::Result<Arc<Link>> {
    let randoms = ClientRandoms::generate()?;
    let mut client = AsyncClient::negotiate(
        carrier,
        config.tls()?.connection()?,
        &randoms.record(
            config.options.as_bytes(),
            config.peer_info.as_bytes(),
            config.username.as_bytes(),
            config.password.as_bytes(),
        ),
        &config.cipher_policy(),
        NegotiationOptions {
            auth: config.auth,
            comp_lzo: config.comp_lzo,
        },
    )
    .await?;
    if let Some(window) = config.transition_window {
        client.set_transition_window(window);
    }
    let prefixes = &client.negotiated.push.prefixes;
    let ipv6 = prefixes
        .iter()
        .any(|prefix| prefix.addr().to_canonical().is_ipv6());
    let mtu = config.stack_mtu(ipv6)?;
    let ipv6_mtu_limited = ipv6 && config.congestion.is_none() && mtu < 1280;
    // sing-wireguard's gVisor device always selects CUBIC. Use the stack
    // with IP fragmentation and reassembly for both OpenVPN profiles.
    let congestion = config.congestion.unwrap_or(TcpCongestion::Cubic);
    let (stack, input, output) = IpStack::open(prefixes, mtu, Some(congestion))?;
    let nameservers = config.nameservers.clone();
    let closed = CancellationToken::new();
    let finish = closed.clone().drop_guard();
    let worker = tokio::spawn(async move {
        let _finish = finish;
        if let Err(error) = exchange(client, &config, input, output, ipv6_mtu_limited).await {
            tracing::debug!(server = %config.server, %error, "OpenVPN link closed");
        }
    });
    Ok(Arc::new_cyclic(|link| Link {
        context: PooledDialContext::new(context),
        stack,
        ipv6_mtu_limited,
        dns: (!nameservers.is_empty()).then(|| {
            context.resolver.for_routed_nameservers(
                nameservers,
                Arc::new(dns::TunnelRoute::new(link.clone())),
                ipv6,
            )
        }),
        closed,
        worker,
    }))
}

async fn exchange(
    mut client: AsyncClient<impl Carrier>,
    config: &Config,
    input: IpInput,
    mut output: mpsc::Receiver<Vec<u8>>,
    ipv6_mtu_limited: bool,
) -> io::Result<()> {
    let now = Instant::now();
    let mut sent = now;
    let mut received = now;
    let mut ping = ticker(now, config.ping);
    let mut restart = ticker(now, config.ping_restart);
    loop {
        tokio::select! {
            event = client.next_carrier_event() => {
                let Some(event) = event? else {
                    return Err(closed());
                };
                match client.handle_carrier_event(event).await? {
                    Some(ClientEvent::Data(payload)) => {
                        received = Instant::now();
                        if let DataPayload::Ip(packet) = payload {
                            input.try_send(packet)?;
                        }
                    }
                    Some(ClientEvent::Control(plaintext)) => client.input_control(&plaintext)?,
                    Some(ClientEvent::PeerReset(_)) => {
                        let randoms = ClientRandoms::generate()?;
                        let record = randoms.record(config.options.as_bytes(), config.peer_info.as_bytes(), config.username.as_bytes(), config.password.as_bytes());
                        client.renegotiate(
                            config.tls()?.connection()?,
                            &record,
                            &config.cipher_policy(),
                            config.auth,
                            Instant::now() + REKEY_TIMEOUT,
                        ).await?;
                        sent = Instant::now();
                        received = sent;
                    }
                    None => {}
                }
            }
            packet = output.recv() => {
                let Some(packet) = packet else {
                    return Err(closed());
                };
                // gVisor keeps the link open and refuses individual IPv6 writes below 1280.
                if ipv6_mtu_limited && packet.first().is_some_and(|byte| byte >> 4 == 6) {
                    continue;
                }
                client.send_ip(&packet).await?;
                sent = Instant::now();
            }
            now = tick(&mut ping) => {
                if now.saturating_duration_since(sent) >= config.ping {
                    client.send_ping().await?;
                    sent = Instant::now();
                }
            }
            now = tick(&mut restart) => {
                if now.saturating_duration_since(received) >= config.ping_restart {
                    return Err(io::Error::new(io::ErrorKind::TimedOut, "OpenVPN ping-restart"));
                }
            }
        }
    }
}

fn ticker(now: Instant, period: Duration) -> Option<Interval> {
    (!period.is_zero()).then(|| {
        let mut ticker = interval_at(now + period, period);
        ticker.set_missed_tick_behavior(MissedTickBehavior::Skip);
        ticker
    })
}

async fn tick(ticker: &mut Option<Interval>) -> Instant {
    match ticker {
        Some(ticker) => {
            ticker.tick().await;
            Instant::now()
        }
        None => pending().await,
    }
}
