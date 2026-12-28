//! Direct UDP transport actor.
//!
//! This is an involved wrapper around a [`UdpSocket`] to make it function as an underlay transport.
//! Technically, it's actually two sockets, an IPv4 and an IPv6 (if available). Both are bound
//! to the unspecified address for their network type (`0.0.0.0` or `::`), and the socket to use to
//! send a packet is determined by its address type.
//!
//! The primary function of this actor is just to bridge UDP tx/rx to its dataplane queues. But
//! also, because it's the actor that holds the UDP socket(s) (and hence knows the ports each is
//! bound on), it's additionally responsible for reporting this node's UDP endpoints on the bus (the
//! control actor reports these to control, and the path discovery actor uses this to set its
//! `CallMeMaybe` endpoints). It just aggregates the netmon and stun discovered addresses to
//! (combining the netmon addresses with the local port) to make this report.
//!
//! No disco concerns are directly handled by this actor; these are done in [`disco`][crate::disco]
//! (incoming `CallMeMaybe` and `Ping`s from peers) and [`path_discoverer`][crate::path_discoverer]
//! (PD for outgoing traffic). Other parts of the system can trigger underlay packets to be sent
//! by this actor directly via [`dataplane::SendUnderlay`][crate::dataplane::SendUnderlay] (only to
//! be used when absolutely necessary, i.e. disco).

use std::{
    collections::HashMap,
    io,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    sync::Arc,
    time::Instant,
};

use bytes::BytesMut;
use futures::Stream;
use futures_util::StreamExt;
use kameo::{
    actor::ActorRef,
    message::{Context, Message, StreamMessage},
};
use tokio::{net::UdpSocket, task::AbortHandle};
use tokio_stream::wrappers::UnboundedReceiverStream;
use ts_control::{Endpoint, EndpointType};
use ts_dataplane::async_tokio::{FromUnderlay, ToUnderlay, Tx};
use ts_packet::PacketMut;
use ts_transport::{DynEndpoint, UnderlayTransportId};

use crate::{
    dataplane::DataplaneActor,
    disco::SendDisco,
    env::Env,
    netmon,
    network::{BoundUdpSocket, LinkAction},
    stunner::StunAddress,
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct DirectTransport {
    pub id: UnderlayTransportId,
    pub ipv4: bool,
    pub ipv6: bool,
}

struct Socket {
    bound: Arc<BoundUdpSocket>,
    local: SocketAddr,
    reader: AbortHandle,
}

impl Drop for Socket {
    fn drop(&mut self) {
        // 即使旧链路没有后续数据，也不能让接收任务占住套接字。
        self.reader.abort();
    }
}

impl Socket {
    async fn bind(
        env: &Env,
        slf: &ActorRef<DirectActor>,
        ip: IpAddr,
        generation: u64,
    ) -> io::Result<Self> {
        let addr = SocketAddr::new(ip, 0);
        let socket = match &env.udp_binder {
            Some(binder) => binder.bind_udp(addr, false).await?,
            None if cfg!(target_env = "ohos") || env.host_network => {
                return Err(io::ErrorKind::PermissionDenied.into());
            }
            None => BoundUdpSocket::Os(UdpSocket::bind(addr).await?),
        };
        let local = socket.local_addr()?;
        let ipv4 = addr.is_ipv4();
        let bound = Arc::new(socket);
        let stream = udp_rx(bound.clone()).map(move |batch| UdpRx {
            generation,
            ipv4,
            batch,
        });
        let reader = slf.attach_stream(stream.boxed(), (), ()).abort_handle();
        Ok(Self {
            bound,
            local,
            reader,
        })
    }

    async fn send_to(&self, buf: &[u8], target: SocketAddr) -> io::Result<usize> {
        // 按地址族选好套接字后，发送热路径不必为每个数据报再查一次本地地址。
        match self.bound.as_os() {
            Some(socket) if self.local.is_ipv4() == target.is_ipv4() => {
                socket.send_to(buf, target).await
            }
            _ => self.bound.send_to(buf, target).await,
        }
    }
}

pub struct DirectActor {
    transport_id: UnderlayTransportId,

    sock4: Option<Socket>,
    sock6: Option<Socket>,
    generation: u64,
    bound_at: Instant,

    tx: Tx<FromUnderlay>,

    stun_addr: Option<SocketAddr>,
    addrs_v4: Vec<Endpoint>,
    addrs_v6: Vec<Endpoint>,

    env: Env,
}

#[derive(Clone, Debug)]
pub struct NewEndpoints(pub Arc<[Endpoint]>);

type Batch = HashMap<SocketAddr, Vec<PacketMut>>;

struct UdpRx {
    generation: u64,
    ipv4: bool,
    batch: io::Result<Batch>,
}
struct UdpTx(ToUnderlay);

impl DirectActor {
    async fn publish_endpoints(&self) -> Result<(), crate::Error> {
        self.env
            .publish(NewEndpoints(
                self.addrs_v4
                    .iter()
                    .copied()
                    .chain(self.addrs_v6.iter().copied())
                    .chain(self.stun_addr.into_iter().map(|addr| Endpoint {
                        endpoint: addr,
                        ty: EndpointType::Stun,
                    }))
                    .collect(),
            ))
            .await
    }

    fn sock(&self, ipv4: bool) -> Option<&Socket> {
        if ipv4 {
            self.sock4.as_ref()
        } else {
            self.sock6.as_ref()
        }
    }

    async fn publish_transport(&self) -> Result<(), crate::Error> {
        self.env
            .publish(DirectTransport {
                id: self.transport_id,
                ipv4: self.sock4.is_some(),
                ipv6: self.sock6.is_some(),
            })
            .await
    }

    async fn bind(&mut self, slf: &ActorRef<Self>) -> io::Result<()> {
        self.sock4 = Some(
            Socket::bind(
                &self.env,
                slf,
                Ipv4Addr::UNSPECIFIED.into(),
                self.generation,
            )
            .await?,
        );
        self.sock6 = match Socket::bind(
            &self.env,
            slf,
            Ipv6Addr::UNSPECIFIED.into(),
            self.generation,
        )
        .await
        {
            Ok(socket) => Some(socket),
            Err(error) => {
                tracing::debug!(kind = ?error.kind(), "无法绑定 IPv6 直连套接字");
                None
            }
        };
        self.bound_at = Instant::now();
        Ok(())
    }

    async fn publish_host(&mut self, state: Arc<netmon::State>) -> Result<(), crate::Error> {
        self.set_addresses(&state);
        self.env.publish(state).await?;
        self.publish_endpoints().await
    }
}

impl kameo::Actor for DirectActor {
    type Args = (Env, Option<crate::network::Network>);
    type Error = crate::Error;

    async fn on_start(
        (env, network): Self::Args,
        slf: ActorRef<Self>,
    ) -> Result<Self, Self::Error> {
        let (id, rx, tx) = env
            .ask::<DataplaneActor, _>(None, crate::dataplane::NewUnderlayTransport, true)
            .await?;

        let startup_error = |error: io::Error| {
            tracing::error!(kind = ?error.kind(), "启动 UDP 直连传输失败");
            crate::Error {
                kind: crate::ErrorKind::ReplyErr,
                message_ty: Some("DirectActor::on_start"),
                target_actor: Some((&slf).into()),
            }
        };
        let mut actor = Self {
            transport_id: id,
            sock4: None,
            sock6: None,
            generation: 0,
            bound_at: Instant::now(),
            env,
            stun_addr: None,
            addrs_v4: vec![],
            addrs_v6: vec![],
            tx,
        };
        actor.bind(&slf).await.map_err(startup_error)?;
        actor.publish_transport().await?;
        slf.attach_stream(UnboundedReceiverStream::new(rx).map(UdpTx), (), ());

        actor.env.subscribe::<StunAddress>(&slf).await?;
        if let Some(network) = network {
            let (initial, changes) = netmon::host_states(network).map_err(startup_error)?;
            actor.publish_host(initial).await?;
            slf.attach_stream(changes.boxed(), (), ());
        } else {
            actor.env.subscribe::<Arc<netmon::State>>(&slf).await?;
        }
        actor.env.subscribe::<SendDisco>(&slf).await?;
        actor.env.register(None, &slf).await?;
        Ok(actor)
    }
}

#[kameo::messages]
impl DirectActor {
    #[message]
    pub async fn send_stun(&self, buf: BytesMut, ep: SocketAddr) -> io::Result<()> {
        let sock = self
            .sock(ep.is_ipv4())
            .ok_or(io::ErrorKind::AddrNotAvailable)?;
        sock.send_to(&buf, ep).await.map(|_| ())
    }
}

fn udp_rx(sock: Arc<BoundUdpSocket>) -> impl Stream<Item = io::Result<Batch>> {
    let buf = vec![0u8; usize::from(u16::MAX)];
    futures_util::stream::try_unfold((sock, buf), async |(sock, mut buf)| {
        let (n, who) = sock.recv_from(&mut buf).await?;
        let mut batch = Batch::new();
        batch
            .entry(who)
            .or_default()
            .push(PacketMut::from(&buf[..n]));

        // 自定义传输没有非阻塞读取接口。系统套接字批量读取，并为切网取消保留调度机会。
        if let Some(os) = sock.as_os() {
            for _ in 1..256 {
                match os.try_recv_from(&mut buf) {
                    Ok((n, who)) => batch
                        .entry(who)
                        .or_default()
                        .push(PacketMut::from(&buf[..n])),
                    Err(error) if error.kind() == io::ErrorKind::WouldBlock => break,
                    Err(error) if error.kind() == io::ErrorKind::ConnectionReset => continue,
                    Err(error) => return Err(error),
                }
            }
        }
        Ok(Some((batch, (sock, buf))))
    })
}

impl Message<SendDisco> for DirectActor {
    type Reply = ();

    async fn handle(
        &mut self,
        SendDisco { ep, buf }: SendDisco,
        _ctx: &mut Context<Self, Self::Reply>,
    ) {
        let Some(ep) = ep.as_udp() else {
            return;
        };

        let Some(sock) = self.sock(ep.is_ipv4()) else {
            tracing::trace!("当前地址族没有可用的直连套接字");
            return;
        };

        if let Err(e) = sock.send_to(&buf, ep).await {
            tracing::warn!(kind = ?e.kind(), "发送直连探测报文失败");
        }
    }
}

const CGNAT_RANGE: ipnet::Ipv4Net = ipnet::Ipv4Net::new_assert(Ipv4Addr::new(100, 64, 0, 0), 10);
const TS_IP6_ULA: ipnet::Ipv6Net =
    ipnet::Ipv6Net::new_assert(Ipv6Addr::new(0xfd7a, 0x115c, 0xa1e0, 0, 0, 0, 0, 0), 48);

fn is_tailscale(ip: &IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => CGNAT_RANGE.contains(v4),
        IpAddr::V6(v6) => TS_IP6_ULA.contains(v6),
    }
}

impl DirectActor {
    fn set_addresses(&mut self, msg: &netmon::State) {
        self.addrs_v4.clear();
        self.addrs_v6.clear();
        let mut regular = false;
        let mut per_subnet = HashMap::new();
        for (id, addr) in msg.up_addrs() {
            let ip = addr.addr();

            let invalid = match ip {
                IpAddr::V4(v4) => {
                    v4.is_broadcast()
                        || v4.is_loopback()
                        || v4.is_unspecified()
                        || (v4.is_documentation() && !self.env.host_network)
                        || v4.is_multicast()
                }
                IpAddr::V6(v6) => v6.is_multicast() || v6.is_unspecified() || v6.is_loopback(),
            };

            if invalid {
                continue;
            }

            // NOTE(npry): this might be overly defensive -- while it probably makes sense to avoid
            // nesting our traffic through a VPN tun device if possible, this does cut off a
            // potential connectivity path, and we don't actually know for sure that it's tailscale.
            // Notionally, it's better to connect through another tailnet (via tailscaled) or a
            // 3rd-party VPN than not at all, but it may also make debugging horrible and this is
            // likely an edge case, so skip for the time being.
            if is_tailscale(&ip) {
                continue;
            }

            let Some(socket) = self.sock(ip.is_ipv4()) else {
                continue;
            };
            // 代理没有可拨入的本地端口，不得把物理接口暴露为代理的直连端点。
            if socket.local.port() == 0
                || (!socket.local.ip().is_unspecified() && socket.local.ip() != ip)
            {
                continue;
            }
            let sockaddr = SocketAddr::new(ip, socket.local.port());

            // 宿主链路优先使用普通地址；同一接口和子网最多公布两个全局 IPv6 地址。
            let fallback = match ip {
                IpAddr::V4(v4) => v4.is_link_local(),
                IpAddr::V6(v6) => v6.is_unique_local(),
            };
            if self.env.host_network && !fallback && ip.is_ipv6() {
                let count = per_subnet.entry((id, addr.trunc())).or_insert(0);
                if *count == 2 {
                    continue;
                }
                *count += 1;
            }
            regular |= !fallback;

            let ty = match ip {
                IpAddr::V4(x) => {
                    if x.is_link_local() || x.is_private() {
                        EndpointType::Local
                    } else {
                        EndpointType::Unknown
                    }
                }
                IpAddr::V6(x) => {
                    if x.is_unique_local() || x.is_unicast_link_local() {
                        EndpointType::Local
                    } else {
                        EndpointType::Unknown
                    }
                }
            };

            let ep = Endpoint {
                ty,
                endpoint: sockaddr,
            };

            if ep.endpoint.is_ipv4() {
                self.addrs_v4.push(ep);
            } else {
                self.addrs_v6.push(ep);
            }
        }
        if self.env.host_network {
            if regular {
                self.addrs_v4
                    .retain(|ep| !matches!(ep.endpoint.ip(), IpAddr::V4(ip) if ip.is_link_local()));
                self.addrs_v6.retain(
                    |ep| !matches!(ep.endpoint.ip(), IpAddr::V6(ip) if ip.is_unique_local()),
                );
            }
            for endpoints in [&mut self.addrs_v4, &mut self.addrs_v6] {
                endpoints.sort_unstable_by_key(|ep| ep.endpoint);
                endpoints.dedup_by_key(|ep| ep.endpoint);
            }
        }
    }
}

impl Message<Arc<netmon::State>> for DirectActor {
    type Reply = ();

    async fn handle(&mut self, msg: Arc<netmon::State>, ctx: &mut Context<Self, Self::Reply>) {
        self.set_addresses(&msg);
        if self.publish_endpoints().await.is_err() {
            ctx.stop();
        }
    }
}

impl Message<StreamMessage<netmon::HostChange, (), ()>> for DirectActor {
    type Reply = ();

    async fn handle(
        &mut self,
        msg: StreamMessage<netmon::HostChange, (), ()>,
        ctx: &mut Context<Self, Self::Reply>,
    ) {
        let StreamMessage::Next(change) = msg else {
            return;
        };
        let replace = match change.action {
            LinkAction::Offline | LinkAction::Major => true,
            LinkAction::Minor { viable } => viable && self.sock4.is_none(),
        };
        if replace {
            // 已排队的旧套接字报文和 STUN 结果不能跨越重绑边界。
            self.generation += 1;
            self.env
                .link
                .send_replace(change.action != LinkAction::Offline);
            self.sock4 = None;
            self.sock6 = None;
            self.stun_addr = None;
            if change.action != LinkAction::Offline
                && let Err(error) = self.bind(ctx.actor_ref()).await
            {
                tracing::warn!(kind = ?error.kind(), "重绑宿主 UDP 套接字失败");
            }
            if self.publish_transport().await.is_err() {
                ctx.stop();
                return;
            }
        }
        if self.publish_host(change.state).await.is_err() {
            ctx.stop();
        }
    }
}

impl Message<StunAddress> for DirectActor {
    type Reply = ();

    async fn handle(&mut self, msg: StunAddress, ctx: &mut Context<Self, Self::Reply>) {
        if msg.measured < self.bound_at || self.sock(msg.addr.is_ipv4()).is_none() {
            return;
        }
        self.stun_addr = Some(msg.addr);
        if self.publish_endpoints().await.is_err() {
            ctx.stop();
        }
    }
}

impl Message<StreamMessage<UdpTx, (), ()>> for DirectActor {
    type Reply = ();

    async fn handle(
        &mut self,
        msg: StreamMessage<UdpTx, (), ()>,
        ctx: &mut Context<Self, Self::Reply>,
    ) {
        let (ep_info, pkts) = match msg {
            StreamMessage::Next(msg) => msg.0,
            StreamMessage::Finished(_) => {
                tracing::warn!("udp tx stream shut down, closing");
                ctx.stop();
                return;
            }
            _ => return,
        };

        if pkts.is_empty() {
            return;
        }

        let Some(addr) = ep_info.as_udp() else {
            tracing::warn!("UDP 直连端点类型错误");
            return;
        };

        let Some(sock) = self.sock(addr.is_ipv4()) else {
            tracing::debug!("当前地址族的 UDP 直连传输不可用");
            return;
        };

        tracing::trace!(n_pkts = pkts.len(), "udp tx batch");

        for pkt in pkts {
            if let Err(e) = sock.send_to(&pkt, addr).await {
                tracing::error!(kind = ?e.kind(), "发送 UDP 报文失败");
            }
        }
    }
}

impl Message<StreamMessage<UdpRx, (), ()>> for DirectActor {
    type Reply = ();

    async fn handle(
        &mut self,
        msg: StreamMessage<UdpRx, (), ()>,
        ctx: &mut Context<Self, Self::Reply>,
    ) {
        let StreamMessage::Next(rx) = msg else { return };
        if rx.generation != self.generation {
            return;
        }
        match rx.batch {
            Ok(batch) => {
                for (ep, packets) in batch {
                    if self
                        .tx
                        .send((self.transport_id, DynEndpoint::udp(ep), packets))
                        .is_err()
                    {
                        ctx.stop();
                        return;
                    }
                }
            }
            Err(error) => {
                tracing::warn!(kind = ?error.kind(), ipv4 = rx.ipv4, "UDP 接收任务退出");
                if rx.ipv4 {
                    self.sock4 = None;
                    self.addrs_v4.clear();
                    self.stun_addr = None;
                } else {
                    self.sock6 = None;
                    self.addrs_v6.clear();
                }
                if self.publish_transport().await.is_err()
                    || self.publish_endpoints().await.is_err()
                {
                    ctx.stop();
                }
            }
        }
    }
}
