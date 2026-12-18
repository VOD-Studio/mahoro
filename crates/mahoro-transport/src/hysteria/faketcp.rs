//! Hysteria FakeTCP: QUIC packets carried in TCP segments over raw IP sockets.
//!
//! A kernel TCP connection opens the flow and is then muted with TTL 1 and an iptables rule.
//! Raw sockets capture the peer's segments and send PSH/ACK segments that follow the sequence
//! numbers seen on the wire.

use std::collections::HashMap;
use std::fmt;
use std::future::Future;
use std::io::{self, IoSliceMut};
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::process::{Command, Stdio};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::task::{Context, Poll, ready};
use std::time::{Duration, Instant};

use network_interface::{Addr, NetworkInterface, NetworkInterfaceConfig};
use nix::sys::socket::{setsockopt, sockopt};
use quinn_jls::udp::{RecvMeta, Transmit};
use quinn_jls::{AsyncUdpSocket, UdpSender};
use socket2::{Domain, Protocol, SockRef, Socket, Type};
use tokio::net::{TcpListener, TcpSocket, TcpStream, UdpSocket};
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

use super::udp::{PacketBatch, PacketCodec};

/// Flows without inbound segments for this long are dropped by the sweep.
const EXPIRE: Duration = Duration::from_secs(60);
/// The reference capture buffer; the kernel truncates longer segments to it.
const CAPTURE_BUFFER: usize = 2048;
/// quic-go asks for 7 MiB socket buffers on every packet connection it wraps.
const SOCKET_BUFFER: usize = 7 << 20;
const HEADER_LEN: usize = 20;
const PSH_ACK: u8 = 0x18;

type Message = (Vec<u8>, SocketAddr);

/// A TCP-segment packet connection, as returned by the reference's `Dial` and `Listen`.
pub struct FakeTcp {
    inner: Arc<Inner>,
    messages: mpsc::Receiver<Message>,
}

/// Connects to a FakeTCP server. `interface` is the global `interface-name`: like the
/// reference, the outbound's own interface, routing mark and dialer proxy do not apply.
pub async fn dial(remote: SocketAddr, interface: Option<&str>) -> io::Result<FakeTcp> {
    let remote = canonical(remote);
    let local = interface
        .filter(|name| !name.is_empty())
        .map(|name| interface_address(name, remote.ip()))
        .transpose()?;
    let socket = if remote.is_ipv4() {
        TcpSocket::new_v4()?
    } else {
        TcpSocket::new_v6()?
    };
    // 握手与数据使用不同的 fd，必须各自保护，且都要早于 bind/connect。
    mahoro_net::dialer::apply_socket_protection(&SockRef::from(&socket))?;
    let mut raw_peer = remote;
    raw_peer.set_port(0);
    let handle = Handle::open(remote.ip(), local, Some(raw_peer))?;

    if let Some(local) = local {
        // The reference binds the interface address with the server's port as the local port.
        socket.bind(SocketAddr::new(local, remote.port()))?;
    }
    let stream = socket.connect(remote).await?;
    let local = stream.local_addr()?;
    let peer = canonical(stream.peer_addr()?);
    let conn = Conn::new(stream);
    let (inner, messages) = Inner::new(local, true);
    lock(&inner.flows)
        .entry(peer)
        .or_insert_with(Flow::new)
        .conn = Some(conn.clone());
    *lock(&inner.tcp) = Some(conn.clone());
    let fake = FakeTcp { inner, messages };
    raise_buffers(std::slice::from_ref(&handle));
    tokio::spawn(capture(fake.inner.clone(), handle, local.port()));
    tokio::spawn(sweep(fake.inner.clone()));

    set_ttl(&conn.stream, 1)?;
    let rules = Rule::pair(&[
        "-d".to_owned(),
        remote.ip().to_string(),
        "--dport".to_owned(),
        remote.port().to_string(),
    ]);
    *lock(&fake.inner.rules) = install(rules).await;
    Ok(fake)
}

/// Accepts FakeTCP flows on `local`, capturing on every interface address when it is unspecified.
///
/// Like the reference, segments are captured for the configured port, so port 0 never matches.
pub async fn listen(local: SocketAddr) -> io::Result<FakeTcp> {
    let addresses = if local.ip().is_unspecified() {
        NetworkInterface::show()
            .map_err(io::Error::other)?
            .into_iter()
            .flat_map(|interface| interface.addr)
            .map(|address| address.ip())
            .collect()
    } else {
        vec![local.ip()]
    };
    let mut handles = Vec::new();
    let mut last_error = None;
    for address in addresses {
        match Handle::open(address, Some(address), None) {
            Ok(handle) => handles.push(handle),
            Err(error) if local.ip().is_unspecified() => last_error = Some(error),
            Err(error) => return Err(error),
        }
    }
    if handles.is_empty() {
        return Err(last_error.unwrap_or_else(|| io::Error::other("no interface address")));
    }

    let listener = TcpListener::bind(local).await?;
    let (inner, messages) = Inner::new(listener.local_addr()?, false);
    let fake = FakeTcp { inner, messages };
    raise_buffers(&handles);
    for handle in handles {
        tokio::spawn(capture(fake.inner.clone(), handle, local.port()));
    }
    tokio::spawn(sweep(fake.inner.clone()));
    let rules = Rule::pair(&["--sport".to_owned(), local.port().to_string()]);
    *lock(&fake.inner.rules) = install(rules).await;
    tokio::spawn(accept(fake.inner.clone(), listener));
    Ok(fake)
}

impl FakeTcp {
    #[must_use]
    pub fn local_addr(&self) -> SocketAddr {
        self.inner.local
    }

    /// A handle that closes this connection while its QUIC endpoint still owns it.
    #[must_use]
    pub fn closer(&self) -> Closer {
        Closer(self.inner.clone())
    }
}

impl Drop for FakeTcp {
    fn drop(&mut self) {
        let rules = self.inner.shutdown();
        if !rules.is_empty() {
            std::thread::spawn(move || remove(rules));
        }
    }
}

impl fmt::Debug for FakeTcp {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("FakeTcp")
            .field("local", &self.inner.local)
            .finish_non_exhaustive()
    }
}

/// Closes a FakeTCP connection, as quic-go does when its single-use transport ends.
pub struct Closer(Arc<Inner>);

impl Closer {
    pub async fn close(self) {
        let rules = self.0.shutdown();
        if !rules.is_empty() {
            let _ = tokio::task::spawn_blocking(move || remove(rules)).await;
        }
    }
}

struct Inner {
    flows: Mutex<HashMap<SocketAddr, Flow>>,
    local: SocketAddr,
    connected: bool,
    tcp: Mutex<Option<Conn>>,
    rules: Mutex<Vec<Rule>>,
    die: CancellationToken,
    messages: mpsc::Sender<Message>,
}

impl Inner {
    fn new(local: SocketAddr, connected: bool) -> (Arc<Self>, mpsc::Receiver<Message>) {
        // The reference hands captured payloads over an unbuffered channel.
        let (messages, receiver) = mpsc::channel(1);
        let inner = Arc::new(Self {
            flows: Mutex::default(),
            local,
            connected,
            tcp: Mutex::default(),
            rules: Mutex::default(),
            die: CancellationToken::new(),
            messages,
        });
        (inner, receiver)
    }

    fn send(&self, payload: &[u8], destination: SocketAddr) -> Result<(), SendError> {
        if self.die.is_cancelled() {
            return Err(SendError::Io(io::ErrorKind::UnexpectedEof.into()));
        }
        let destination = canonical(destination);
        let mut flows = lock(&self.flows);
        let flow = flows.entry(destination).or_insert_with(Flow::new);
        // Without a captured segment there is no route yet; the reference drops the packet.
        let Some(handle) = flow.handle.clone() else {
            return Ok(());
        };
        let window = rand::random::<u16>() | 0x8000;
        let packet = segment(
            SocketAddr::new(handle.ip, self.local.port()),
            destination,
            flow.seq,
            flow.ack,
            window,
            payload,
        );
        let sent = if self.connected {
            handle.socket.try_send(&packet)
        } else {
            let mut target = destination;
            target.set_port(0);
            handle.socket.try_send_to(&packet, target)
        };
        if sent
            .as_ref()
            .is_err_and(|error| error.kind() == io::ErrorKind::WouldBlock)
        {
            return Err(SendError::Blocked(handle));
        }
        flow.seq = flow.seq.wrapping_add(payload.len() as u32);
        sent.map(drop).map_err(SendError::Io)
    }

    /// Stops capture, closes the kernel connections with TTL 64 and returns the rules to delete.
    fn shutdown(&self) -> Vec<Rule> {
        self.die.cancel();
        if let Some(conn) = lock(&self.tcp).take() {
            conn.close();
        }
        for (_, flow) in lock(&self.flows).drain() {
            if let Some(conn) = flow.conn {
                conn.close();
            }
        }
        std::mem::take(&mut *lock(&self.rules))
    }
}

enum SendError {
    Blocked(Arc<Handle>),
    Io(io::Error),
}

struct Flow {
    conn: Option<Conn>,
    handle: Option<Arc<Handle>>,
    seq: u32,
    ack: u32,
    seen: Instant,
}

impl Flow {
    fn new() -> Self {
        Self {
            conn: None,
            handle: None,
            seq: 0,
            ack: 0,
            seen: Instant::now(),
        }
    }

    /// Follows the peer's numbering from one captured segment, as the reference does.
    fn observe(&mut self, segment: &Segment<'_>) {
        self.seen = Instant::now();
        if segment.flag(ACK) {
            self.seq = segment.ack;
        }
        if segment.flag(SYN) {
            self.ack = segment.seq.wrapping_add(1);
        }
        if segment.flag(PSH) && self.ack == segment.seq {
            self.ack = segment.seq.wrapping_add(segment.payload.len() as u32);
        }
    }
}

/// A raw IP socket for TCP segments.
struct Handle {
    socket: UdpSocket,
    ip: IpAddr,
    ipv4: bool,
}

impl Handle {
    fn open(
        family: IpAddr,
        local: Option<IpAddr>,
        peer: Option<SocketAddr>,
    ) -> io::Result<Arc<Self>> {
        let ipv4 = family.is_ipv4();
        let domain = if ipv4 { Domain::IPV4 } else { Domain::IPV6 };
        let raw = Socket::new(domain, Type::RAW, Some(Protocol::TCP))?;
        raw.set_nonblocking(true)?;
        if peer.is_some() {
            mahoro_net::dialer::apply_socket_protection(&raw)?;
        }
        if let Some(local) = local {
            raw.bind(&SocketAddr::new(local, 0).into())?;
        }
        if let Some(peer) = peer {
            raw.connect(&peer.into())?;
        }
        // Tokio's datagram socket only issues recvfrom and sendto on the raw descriptor.
        let socket = UdpSocket::from_std(raw.into())?;
        let ip = socket.local_addr()?.ip();
        Ok(Arc::new(Self { socket, ip, ipv4 }))
    }
}

/// A kernel TCP connection whose incoming bytes are discarded.
#[derive(Clone)]
struct Conn {
    stream: Arc<TcpStream>,
    stop: CancellationToken,
}

impl Conn {
    fn new(stream: TcpStream) -> Self {
        let conn = Self {
            stream: Arc::new(stream),
            stop: CancellationToken::new(),
        };
        let (stream, stop) = (conn.stream.clone(), conn.stop.clone());
        tokio::spawn(async move {
            let mut buffer = vec![0; 32 * 1024];
            loop {
                tokio::select! {
                    () = stop.cancelled() => return,
                    ready = stream.readable() => if ready.is_err() { return },
                }
                match stream.try_read(&mut buffer) {
                    Ok(0) => return,
                    Ok(_) => {}
                    Err(error) if error.kind() == io::ErrorKind::WouldBlock => {}
                    Err(_) => return,
                }
            }
        });
        conn
    }

    fn close(&self) {
        let _ = set_ttl(&self.stream, 64);
        self.stop.cancel();
    }
}

async fn capture(inner: Arc<Inner>, handle: Arc<Handle>, port: u16) {
    let mut buffer = vec![0; CAPTURE_BUFFER];
    loop {
        let received = tokio::select! {
            () = inner.die.cancelled() => return,
            received = handle.socket.recv_from(&mut buffer) => received,
        };
        let Ok((len, mut source)) = received else {
            return;
        };
        let packet = &buffer[..len];
        let packet = if handle.ipv4 {
            strip_ipv4_header(packet)
        } else {
            packet
        };
        let Some(segment) = Segment::decode(packet) else {
            continue;
        };
        if segment.dst_port != port {
            continue;
        }
        source.set_port(segment.src_port);
        let orphan = {
            let mut flows = lock(&inner.flows);
            let flow = flows.entry(source).or_insert_with(Flow::new);
            flow.observe(&segment);
            flow.handle = Some(handle.clone());
            flow.conn.is_none()
        };
        if !orphan && segment.flag(PSH) {
            let message = (segment.payload.to_vec(), source);
            tokio::select! {
                () = inner.die.cancelled() => return,
                sent = inner.messages.send(message) => if sent.is_err() { return },
            }
        }
    }
}

/// The reference sweeps expired flows once, a minute after the connection opens.
async fn sweep(inner: Arc<Inner>) {
    tokio::select! {
        () = inner.die.cancelled() => return,
        () = tokio::time::sleep(EXPIRE) => {}
    }
    lock(&inner.flows).retain(|_, flow| {
        let live = flow.seen.elapsed() <= EXPIRE;
        if !live && let Some(conn) = &flow.conn {
            conn.close();
        }
        live
    });
}

async fn accept(inner: Arc<Inner>, listener: TcpListener) {
    loop {
        let accepted = tokio::select! {
            () = inner.die.cancelled() => return,
            accepted = listener.accept() => accepted,
        };
        let Ok((stream, peer)) = accepted else {
            return;
        };
        // The reference panics when it cannot mute a connection; this one skips it instead.
        if set_ttl(&stream, 1).is_err() {
            continue;
        }
        let conn = Conn::new(stream);
        lock(&inner.flows)
            .entry(canonical(peer))
            .or_insert_with(Flow::new)
            .conn = Some(conn);
    }
}

fn set_ttl(stream: &TcpStream, ttl: u32) -> io::Result<()> {
    let socket = SockRef::from(stream);
    if stream.local_addr()?.is_ipv4() {
        socket.set_ttl_v4(ttl)
    } else {
        socket.set_unicast_hops_v6(ttl)
    }
}

/// quic-go raises both buffers on every raw socket and forces the first one past the system limit.
fn raise_buffers(handles: &[Arc<Handle>]) {
    for handle in handles {
        let socket = SockRef::from(&handle.socket);
        let _ = socket.set_recv_buffer_size(SOCKET_BUFFER);
        let _ = socket.set_send_buffer_size(SOCKET_BUFFER);
    }
    if let Some(first) = handles.first() {
        let socket = SockRef::from(&first.socket);
        if socket
            .recv_buffer_size()
            .is_ok_and(|size| size < SOCKET_BUFFER)
        {
            let _ = setsockopt(&first.socket, sockopt::RcvBufForce, &SOCKET_BUFFER);
        }
        if socket
            .send_buffer_size()
            .is_ok_and(|size| size < SOCKET_BUFFER)
        {
            let _ = setsockopt(&first.socket, sockopt::SndBufForce, &SOCKET_BUFFER);
        }
    }
}

/// An iptables rule that drops this flow's TTL 1 segments in `filter OUTPUT`.
struct Rule {
    command: &'static str,
    spec: Vec<String>,
}

impl Rule {
    fn pair(filter: &[String]) -> Vec<Self> {
        let rule = |command, matcher: [&str; 3]| {
            let mut spec: Vec<String> = ["-m", matcher[0], matcher[1], matcher[2], "-p", "tcp"]
                .map(str::to_owned)
                .to_vec();
            spec.extend_from_slice(filter);
            spec.extend(["-j".to_owned(), "DROP".to_owned()]);
            Self { command, spec }
        };
        vec![
            rule("iptables", ["ttl", "--ttl-eq", "1"]),
            rule("ip6tables", ["hl", "--hl-eq", "1"]),
        ]
    }

    fn run(&self, action: &str) -> Option<std::process::ExitStatus> {
        Command::new(self.command)
            .args(["-t", "filter", action, "OUTPUT"])
            .args(&self.spec)
            .arg("--wait")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .ok()
    }

    /// go-iptables `Exists` then `Append`: only a rule this connection added is removed at close.
    fn install(self) -> Option<Self> {
        match self.run("-C")?.code() {
            Some(1) => self.run("-A")?.success().then_some(self),
            _ => None,
        }
    }
}

async fn install(rules: Vec<Rule>) -> Vec<Rule> {
    tokio::task::spawn_blocking(move || rules.into_iter().filter_map(Rule::install).collect())
        .await
        .unwrap_or_default()
}

fn remove(rules: Vec<Rule>) {
    for rule in rules {
        rule.run("-D");
    }
}

/// Go's `dialer.LookupLocalAddrFromIfaceName` for a TCP destination.
fn interface_address(name: &str, destination: IpAddr) -> io::Result<IpAddr> {
    let interfaces: Vec<_> = NetworkInterface::show()
        .map_err(io::Error::other)?
        .into_iter()
        .filter(|interface| interface.name == name)
        .collect();
    if interfaces.is_empty() {
        return Err(io::Error::other("interface not found"));
    }
    let addresses = interfaces.into_iter().flat_map(|interface| interface.addr);
    pick_address(
        addresses.map(|address| (address.ip(), netmask(&address))),
        destination,
    )
    .ok_or_else(|| io::Error::other("addr not found"))
}

fn netmask(address: &Addr) -> Option<IpAddr> {
    match address {
        Addr::V4(address) => address.netmask.map(IpAddr::V4),
        Addr::V6(address) => address.netmask.map(IpAddr::V6),
    }
}

/// The first address of the destination's family whose prefix contains it, otherwise the first
/// one that is not link-local.
fn pick_address(
    addresses: impl IntoIterator<Item = (IpAddr, Option<IpAddr>)>,
    destination: IpAddr,
) -> Option<IpAddr> {
    let destination = destination.to_canonical();
    let mut fallback = None;
    for (address, netmask) in addresses {
        if address.is_ipv4() != destination.is_ipv4() {
            continue;
        }
        let link_local = match address {
            IpAddr::V4(address) => address.is_link_local(),
            IpAddr::V6(address) => address.is_unicast_link_local(),
        };
        if fallback.is_none() && !link_local {
            fallback = Some(address);
        }
        let contains = match (address, netmask.unwrap_or(address), destination) {
            (IpAddr::V4(address), IpAddr::V4(mask), IpAddr::V4(destination)) => {
                u32::from(address) & u32::from(mask) == u32::from(destination) & u32::from(mask)
            }
            (IpAddr::V6(address), IpAddr::V6(mask), IpAddr::V6(destination)) => {
                u128::from(address) & u128::from(mask) == u128::from(destination) & u128::from(mask)
            }
            _ => false,
        };
        if contains {
            return Some(address);
        }
    }
    fallback
}

fn canonical(address: SocketAddr) -> SocketAddr {
    match address {
        SocketAddr::V6(v6) => v6
            .ip()
            .to_ipv4_mapped()
            .map_or(address, |ip| SocketAddr::new(ip.into(), v6.port())),
        SocketAddr::V4(_) => address,
    }
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

const SYN: u8 = 0x02;
const PSH: u8 = 0x08;
const ACK: u8 = 0x10;

/// The TCP fields FakeTCP reads, decoded like gopacket's lazy layer: the fixed header is kept
/// when the data offset is invalid, and option errors come after the payload is set.
#[derive(Debug, Default, PartialEq, Eq)]
struct Segment<'a> {
    src_port: u16,
    dst_port: u16,
    seq: u32,
    ack: u32,
    flags: u8,
    payload: &'a [u8],
}

impl<'a> Segment<'a> {
    /// gopacket yields no layer for an empty packet and a zeroed one for a truncated header.
    fn decode(data: &'a [u8]) -> Option<Self> {
        if data.is_empty() {
            return None;
        }
        let Some(header) = data.get(..HEADER_LEN) else {
            return Some(Self::default());
        };
        let offset = usize::from(header[12] >> 4) * 4;
        Some(Self {
            src_port: u16::from_be_bytes([header[0], header[1]]),
            dst_port: u16::from_be_bytes([header[2], header[3]]),
            seq: u32::from_be_bytes([header[4], header[5], header[6], header[7]]),
            ack: u32::from_be_bytes([header[8], header[9], header[10], header[11]]),
            flags: header[13],
            payload: if offset < HEADER_LEN {
                &[]
            } else {
                data.get(offset..).unwrap_or_default()
            },
        })
    }

    fn flag(&self, flag: u8) -> bool {
        self.flags & flag != 0
    }
}

/// Go removes the IPv4 header that raw IPv4 sockets deliver in front of the segment.
fn strip_ipv4_header(packet: &[u8]) -> &[u8] {
    let Some(&first) = packet.first() else {
        return packet;
    };
    let len = usize::from(first & 0x0f) << 2;
    if len < HEADER_LEN || first >> 4 != 4 {
        return packet;
    }
    packet.get(len..).unwrap_or_default()
}

/// A PSH/ACK segment without options, checksummed over the IP pseudo-header.
fn segment(
    from: SocketAddr,
    to: SocketAddr,
    seq: u32,
    ack: u32,
    window: u16,
    payload: &[u8],
) -> Vec<u8> {
    let mut packet = Vec::with_capacity(HEADER_LEN + payload.len());
    packet.extend_from_slice(&from.port().to_be_bytes());
    packet.extend_from_slice(&to.port().to_be_bytes());
    packet.extend_from_slice(&seq.to_be_bytes());
    packet.extend_from_slice(&ack.to_be_bytes());
    packet.extend_from_slice(&[5 << 4, PSH_ACK]);
    packet.extend_from_slice(&window.to_be_bytes());
    packet.extend_from_slice(&[0; 4]);
    packet.extend_from_slice(payload);
    let checksum = checksum(from.ip(), to.ip(), &packet);
    packet[16..18].copy_from_slice(&checksum.to_be_bytes());
    packet
}

fn checksum(source: IpAddr, destination: IpAddr, segment: &[u8]) -> u16 {
    let octets = |ip| match ip {
        IpAddr::V4(ip) => ip.octets().to_vec(),
        IpAddr::V6(ip) => ip.octets().to_vec(),
    };
    let mut sum = 0_u64;
    for bytes in [
        octets(source).as_slice(),
        &octets(destination),
        &(segment.len() as u32).to_be_bytes(),
        &[0, 6],
        segment,
    ] {
        for pair in bytes.chunks(2) {
            sum += u64::from(u16::from_be_bytes([
                pair[0],
                pair.get(1).copied().unwrap_or(0),
            ]));
        }
    }
    while sum > 0xffff {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

/// Quinn socket over a FakeTCP connection, with Hysteria's optional XPlus obfuscation.
pub struct QuicSocket {
    conn: FakeTcp,
    codec: Option<Arc<PacketCodec>>,
}

impl QuicSocket {
    #[must_use]
    pub fn new(conn: FakeTcp, codec: Option<PacketCodec>) -> Self {
        Self {
            conn,
            codec: codec.map(Arc::new),
        }
    }
}

impl fmt::Debug for QuicSocket {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("QuicSocket")
            .field("conn", &self.conn)
            .finish_non_exhaustive()
    }
}

impl AsyncUdpSocket for QuicSocket {
    fn create_sender(&self) -> Pin<Box<dyn UdpSender>> {
        Box::pin(QuicSender {
            inner: self.conn.inner.clone(),
            codec: self.codec.clone(),
            batch: PacketBatch::default(),
            writable: None,
        })
    }

    fn poll_recv(
        &mut self,
        cx: &mut Context<'_>,
        bufs: &mut [IoSliceMut<'_>],
        meta: &mut [RecvMeta],
    ) -> Poll<io::Result<usize>> {
        let (Some(output), Some(meta)) = (bufs.first_mut(), meta.first_mut()) else {
            return Poll::Ready(Ok(0));
        };
        // Yield after a burst of discarded packets so the endpoint can service other work.
        for _ in 0..32 {
            // The connection keeps a sender, so the channel stays open like the reference's.
            let Some((mut payload, source)) = ready!(self.conn.messages.poll_recv(cx)) else {
                return Poll::Pending;
            };
            let len = if let Some(codec) = &self.codec {
                codec.decode(&mut payload, source, output)
            } else {
                let len = payload.len().min(output.len());
                output[..len].copy_from_slice(&payload[..len]);
                (len > 0).then_some(len)
            };
            if let Some(len) = len {
                *meta = RecvMeta::default();
                meta.addr = source;
                meta.len = len;
                meta.stride = len;
                return Poll::Ready(Ok(1));
            }
        }
        cx.waker().wake_by_ref();
        Poll::Pending
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        Ok(self.conn.local_addr())
    }
}

struct QuicSender {
    inner: Arc<Inner>,
    codec: Option<Arc<PacketCodec>>,
    batch: PacketBatch,
    writable: Option<Pin<Box<dyn Future<Output = io::Result<()>> + Send + Sync>>>,
}

impl fmt::Debug for QuicSender {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("QuicSender")
            .field("local", &self.inner.local)
            .finish_non_exhaustive()
    }
}

impl UdpSender for QuicSender {
    fn poll_send(
        self: Pin<&mut Self>,
        transmit: &Transmit<'_>,
        cx: &mut Context<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if transmit
            .segment_size
            .is_some_and(|size| size < transmit.contents.len())
        {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "Hysteria transmit must fit in one UDP datagram",
            )));
        }
        loop {
            if let Some(writable) = this.writable.as_mut() {
                let result = ready!(writable.as_mut().poll(cx));
                this.writable = None;
                result?;
            }
            let packet = if let Some(codec) = &this.codec {
                codec.encode(transmit.contents, &mut this.batch)?;
                this.batch.current().unwrap_or_default()
            } else {
                transmit.contents
            };
            match this.inner.send(packet, transmit.destination) {
                Ok(()) => return Poll::Ready(Ok(())),
                Err(SendError::Blocked(handle)) => {
                    this.writable = Some(Box::pin(async move { handle.socket.writable().await }));
                }
                Err(SendError::Io(error)) => return Poll::Ready(Err(error)),
            }
        }
    }
}

#[cfg(test)]
mod tests;
