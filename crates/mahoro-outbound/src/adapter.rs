//! Core outbound proxy adapter trait, metadata JSON schemas, and delay history tracking.
//!
//! Ported from `reference/mihomo/adapter/adapter.go` and `constant/adapters.go`.

#[cfg(test)]
mod callback_tests;
mod delay;
mod history;
#[cfg(all(test, feature = "embed"))]
mod route_tests;

use std::any::Any;
use std::borrow::Cow;
use std::collections::BTreeMap;
use std::future::Future;
use std::io::{self, IoSlice};
use std::net::{IpAddr, SocketAddr};
use std::ops::RangeInclusive;
use std::pin::Pin;
use std::sync::{Arc, Mutex, RwLock, Weak};
use std::task::{Context, Poll};
use std::time::Duration;

use hickory_proto::op::Message;
use history::{HistoryQueue, UrlHistories};
use indexmap::IndexMap;
use mahoro_common::constant::{DnsMode, LogLevel};
use mahoro_common::metadata::{InboundType, Metadata};
use mahoro_common::structure::{DynValue, StructureDecoder};
use mahoro_dns::resolver::{DnsResolver, IpFamily, QueryInitiator, with_query_initiator};
use mahoro_net::dialer::{Dialer, TcpConnection};
use mahoro_net::interfaces::scoped_ipv6_socket;
use mahoro_net::tcp_brutal::BrutalSocket;
use serde::Serialize;
use time::OffsetDateTime;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

/// Maximum delay history entries retained per proxy (matches mihomo's `maxHistory = 10`).
pub const MAX_DELAY_HISTORY: usize = 10;

/// Underlying TCP stream target eligible for Linux/Android zero-copy `splice(2)` relay.
#[derive(Clone, Copy)]
pub enum TcpSpliceTarget<'a> {
    /// Both directions are raw TCP with no framing prelude remaining.
    Raw(&'a tokio::net::TcpStream),
    /// Write direction is flushed raw TCP; read direction must strip the VLESS v0 response header first.
    VlessResponseHeader(&'a tokio::net::TcpStream),
}

/// Type-erased async bidirectional byte stream returned by outbound adapters.
pub trait AsyncStream: AsyncRead + AsyncWrite + Unpin + Send + Any {
    fn remote_ip(&self) -> Option<IpAddr>;
    fn needs_handshake(&self) -> bool {
        false
    }
    fn is_terminal(&self) -> bool {
        false
    }
    fn as_tcp_stream(&self) -> Option<&tokio::net::TcpStream> {
        None
    }
    fn tcp_splice_target(&self) -> Option<TcpSpliceTarget<'_>> {
        self.as_tcp_stream().map(TcpSpliceTarget::Raw)
    }
}

impl<T: AsyncRead + AsyncWrite + Unpin + Send + 'static> AsyncStream for T {
    fn remote_ip(&self) -> Option<IpAddr> {
        let stream = self as &dyn Any;
        if let Some(tcp) = stream.downcast_ref::<TcpConnection>() {
            return Some(tcp.peer_addr().ip().to_canonical());
        }
        if let Some(tcp) = stream.downcast_ref::<tokio::net::TcpStream>() {
            return tcp.peer_addr().ok().map(|peer| peer.ip().to_canonical());
        }
        if let Some(vmess) =
            stream.downcast_ref::<mahoro_transport::vmess::VmessStream<BoxedStream>>()
        {
            return vmess.get_ref().as_ref().remote_ip();
        }
        if let Some(mekya) = stream.downcast_ref::<mahoro_transport::mekya::Stream>() {
            return mekya.peer_ip();
        }
        stream
            .downcast_ref::<StreamWithPeer>()
            .and_then(|stream| stream.peer)
    }

    fn needs_handshake(&self) -> bool {
        let stream = self as &dyn Any;
        if let Some(tcp) = stream.downcast_ref::<TcpConnection>() {
            return tcp.needs_handshake();
        }
        stream
            .downcast_ref::<StreamWithPeer>()
            .is_some_and(|stream| {
                stream.pending_handshake || stream.stream.as_ref().needs_handshake()
            })
    }

    fn is_terminal(&self) -> bool {
        let stream = self as &dyn Any;
        stream.is::<TerminalStream>()
            || stream
                .downcast_ref::<StreamWithPeer>()
                .is_some_and(|stream| stream.stream.as_ref().is_terminal())
    }

    fn as_tcp_stream(&self) -> Option<&tokio::net::TcpStream> {
        let stream = self as &dyn Any;
        if let Some(tcp) = stream.downcast_ref::<TcpConnection>() {
            return tcp.as_tcp_stream();
        }
        if let Some(direct) = stream.downcast_ref::<crate::outbound::DirectStream>() {
            return direct.as_tcp_stream();
        }
        if let Some(tcp) = stream.downcast_ref::<tokio::net::TcpStream>() {
            return Some(tcp);
        }
        stream
            .downcast_ref::<StreamWithPeer>()
            .filter(|stream| !stream.pending_handshake && stream.first_write.is_none())
            .and_then(|stream| stream.stream.as_ref().as_tcp_stream())
    }

    fn tcp_splice_target(&self) -> Option<TcpSpliceTarget<'_>> {
        if let Some(tcp) = self.as_tcp_stream() {
            return Some(TcpSpliceTarget::Raw(tcp));
        }
        let stream = self as &dyn Any;
        if let Some(vless) =
            stream.downcast_ref::<mahoro_transport::vless::VlessStream<BoxedStream>>()
        {
            if vless.is_request_flushed()
                && let Some(tcp) = vless.get_ref().as_ref().as_tcp_stream()
            {
                if vless.is_response_ready() {
                    return Some(TcpSpliceTarget::Raw(tcp));
                }
                if vless.response_header_unstarted() {
                    return Some(TcpSpliceTarget::VlessResponseHeader(tcp));
                }
            }
            return None;
        }
        stream
            .downcast_ref::<StreamWithPeer>()
            .filter(|stream| !stream.pending_handshake && stream.first_write.is_none())
            .and_then(|stream| stream.stream.as_ref().tcp_splice_target())
    }
}

/// Only transparent peer metadata may be skipped. A deferred handshake or
/// first-write callback still needs to observe the normal write path.
pub fn relay_transport(stream: &mut dyn AsyncStream) -> Option<&mut dyn Any> {
    let stream = stream as &mut dyn Any;
    if stream.is::<StreamWithPeer>() {
        let peer = stream.downcast_mut::<StreamWithPeer>()?;
        if peer.pending_handshake || peer.first_write.is_some() {
            return None;
        }
        return relay_transport(peer.stream.as_mut());
    }
    Some(stream)
}

/// Outbound with no network transport. RejectDrop delays its read-side EOF.
struct TerminalStream {
    eof_delay: Option<Pin<Box<tokio::time::Sleep>>>,
}

pub(crate) fn terminal_stream(delay: Option<Duration>) -> BoxedStream {
    Box::new(TerminalStream {
        eof_delay: delay.map(|duration| Box::pin(tokio::time::sleep(duration))),
    })
}

impl AsyncRead for TerminalStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        _buffer: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if let Some(delay) = &mut self.eof_delay {
            std::task::ready!(delay.as_mut().poll(cx));
        }
        Poll::Ready(Ok(()))
    }
}

impl AsyncWrite for TerminalStream {
    fn poll_write(
        self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        _data: &[u8],
    ) -> Poll<io::Result<usize>> {
        Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()))
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

type FirstWriteCallback = Box<dyn FnOnce(Option<&io::Error>) + Send>;

struct StreamWithPeer {
    stream: BoxedStream,
    peer: Option<IpAddr>,
    pending_handshake: bool,
    first_write: Option<FirstWriteCallback>,
}

impl StreamWithPeer {
    fn complete_write(&mut self, result: io::Result<usize>) -> Poll<io::Result<usize>> {
        self.pending_handshake = false;
        if let Some(callback) = self.first_write.take() {
            callback(result.as_ref().err());
        }
        Poll::Ready(result)
    }
}

pub fn with_remote_ip(stream: BoxedStream, peer: Option<IpAddr>) -> BoxedStream {
    Box::new(StreamWithPeer {
        stream,
        peer,
        pending_handshake: false,
        first_write: None,
    })
}

pub fn with_pending_handshake(stream: BoxedStream, peer: Option<IpAddr>) -> BoxedStream {
    Box::new(StreamWithPeer {
        stream,
        peer,
        pending_handshake: true,
        first_write: None,
    })
}

pub(crate) fn on_first_write(
    stream: BoxedStream,
    callback: impl FnOnce(Option<&io::Error>) + Send + 'static,
) -> BoxedStream {
    let peer = stream.as_ref().remote_ip();
    Box::new(StreamWithPeer {
        stream,
        peer,
        pending_handshake: false,
        first_write: Some(Box::new(callback)),
    })
}

impl AsyncRead for StreamWithPeer {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_read(cx, buf)
    }
}

impl AsyncWrite for StreamWithPeer {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        let result = std::task::ready!(Pin::new(&mut self.stream).poll_write(cx, data));
        self.complete_write(result)
    }

    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        let result = std::task::ready!(Pin::new(&mut self.stream).poll_write_vectored(cx, data));
        self.complete_write(result)
    }

    fn is_write_vectored(&self) -> bool {
        self.stream.is_write_vectored()
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_shutdown(cx)
    }
}

/// Boxed [`AsyncStream`] returned by [`ProxyAdapter::dial_tcp`].
pub type BoxedStream = Box<dyn AsyncStream>;

/// Boxed `Send` future alias used by dyn-compatible [`ProxyAdapter`] methods.
pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// Looks up the active DNS service at the beginning of a relayed request.
pub type DnsService = Arc<dyn Fn() -> Option<Arc<DnsResolver>> + Send + Sync>;

/// Proxy adapter type enum matching mihomo's `/proxies` JSON `"type"` strings.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProxyType {
    Direct,
    Reject,
    RejectDrop,
    Compatible,
    Pass,
    PassRule,
    Rematch,
    Dns,
    Shadowsocks,
    ShadowsocksR,
    Snell,
    Sudoku,
    Socks5,
    Ssh,
    Http,
    Vmess,
    Vless,
    Trojan,
    TrustTunnel,
    Naive,
    Mieru,
    AnyTls,
    Hysteria,
    Hysteria2,
    ShadowQuic,
    GostRelay,
    Tuic,
    WireGuard,
    Masque,
    OpenVpn,
    EasyTier,
    ZeroTier,
    Tailscale,
    Selector,
    Fallback,
    UrlTest,
    Smart,
    LoadBalance,
    Relay,
}

impl ProxyType {
    /// Returns the exact mihomo REST API `"type"` label.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Direct => "Direct",
            Self::Reject => "Reject",
            Self::RejectDrop => "RejectDrop",
            Self::Compatible => "Compatible",
            Self::Pass => "Pass",
            Self::PassRule => "PassRule",
            Self::Rematch => "Rematch",
            Self::Dns => "Dns",
            Self::Shadowsocks => "Shadowsocks",
            Self::ShadowsocksR => "ShadowsocksR",
            Self::Snell => "Snell",
            Self::Sudoku => "Sudoku",
            Self::Socks5 => "Socks5",
            Self::Ssh => "Ssh",
            Self::Http => "Http",
            Self::Vmess => "Vmess",
            Self::Vless => "Vless",
            Self::Trojan => "Trojan",
            Self::TrustTunnel => "TrustTunnel",
            Self::Naive => "Naive",
            Self::Mieru => "Mieru",
            Self::AnyTls => "AnyTLS",
            Self::Hysteria => "Hysteria",
            Self::Hysteria2 => "Hysteria2",
            Self::ShadowQuic => "ShadowQuic",
            Self::GostRelay => "GostRelay",
            Self::Tuic => "Tuic",
            Self::WireGuard => "WireGuard",
            Self::Masque => "Masque",
            Self::OpenVpn => "OpenVPN",
            Self::EasyTier => "EasyTier",
            Self::ZeroTier => "ZeroTier",
            Self::Tailscale => "Tailscale",
            Self::Selector => "Selector",
            Self::Fallback => "Fallback",
            Self::UrlTest => "URLTest",
            Self::Smart => "Smart",
            Self::LoadBalance => "LoadBalance",
            Self::Relay => "Relay",
        }
    }
}

impl Serialize for ProxyType {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(self.as_str())
    }
}

/// Single recorded latency measurement (`constant.DelayHistory`).
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct DelayHistory {
    #[serde(serialize_with = "mahoro_common::local_time::serialize")]
    pub time: OffsetDateTime,
    pub delay: u16,
}

/// Thread-safe ring buffer of recent delay measurements and liveness flag.
#[derive(Debug)]
pub struct DelayStore {
    id: uuid::Uuid,
    #[cfg(feature = "embed")]
    definition: std::sync::OnceLock<RawDefinition>,
    #[cfg(feature = "embed")]
    route_signals: Mutex<Vec<Weak<crate::group::RouteSignal>>>,
    history: HistoryQueue<DelayHistory>,
    urls: RwLock<UrlHistories>,
}

impl Default for DelayStore {
    fn default() -> Self {
        Self {
            id: uuid::Uuid::new_v4(),
            #[cfg(feature = "embed")]
            definition: std::sync::OnceLock::new(),
            #[cfg(feature = "embed")]
            route_signals: Mutex::default(),
            history: HistoryQueue::new(MAX_DELAY_HISTORY),
            urls: RwLock::default(),
        }
    }
}

#[derive(Serialize)]
pub struct UrlHistory {
    pub alive: bool,
    pub history: Vec<DelayHistory>,
}

impl DelayStore {
    /// Creates an empty [`DelayStore`].
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Appends a delay measurement (`0` means unreachable / failed).
    pub fn push(&self, delay_ms: u16) {
        self.history.push(|| DelayHistory {
            time: OffsetDateTime::now_utc(),
            delay: delay_ms,
        });
        #[cfg(feature = "embed")]
        self.notify_health();
    }

    fn push_probe(&self, url: &str, delay: u16, url_delay: u16) {
        self.record_probe(url, delay, url_delay);
        #[cfg(feature = "embed")]
        self.notify_health();
    }

    fn record_probe(&self, url: &str, delay: u16, url_delay: u16) {
        let mut urls = self
            .urls
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let time = OffsetDateTime::now_utc();
        self.history.push(|| DelayHistory { time, delay });
        urls.push(
            url,
            DelayHistory {
                time,
                delay: url_delay,
            },
        );
    }

    pub(crate) fn watch_test_url(&self, url: &Arc<str>) {
        self.urls
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .watch(url);
    }

    pub(crate) fn last_delay_for_url(&self, url: &str) -> Option<u16> {
        self.urls
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .last(url)
    }

    /// Recent probe URLs, ordered by name for controller snapshots.
    pub fn url_history(&self) -> BTreeMap<String, UrlHistory> {
        self.urls
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .snapshot()
    }

    /// Returns a snapshot of the recorded history.
    #[must_use]
    pub fn history(&self) -> Vec<DelayHistory> {
        self.history.snapshot()
    }

    /// Returns the most recent measured delay in milliseconds (`0` if never tested or last failed).
    #[must_use]
    pub fn last_delay(&self) -> u16 {
        self.history.last(|sample| sample.delay).unwrap_or(0)
    }

    /// Returns `true` if the proxy has never failed or its last check succeeded (`delay > 0`).
    #[must_use]
    pub fn alive(&self) -> bool {
        self.history.last(|sample| sample.delay > 0).unwrap_or(true)
    }
}

/// JSON payload returned for each entry in `GET /proxies` and `GET /proxies/:name`.
#[derive(Debug, Clone, Serialize)]
pub struct ProxyInfo {
    pub name: String,
    #[serde(rename = "type")]
    pub proxy_type: ProxyType,
    pub udp: bool,
    pub tfo: bool,
    pub mptcp: bool,
    pub xudp: bool,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub smux: bool,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub uot: bool,
    pub alive: bool,
    pub history: Vec<DelayHistory>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub now: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub all: Option<Vec<String>>,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub hidden: bool,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub icon: String,
}

pub(crate) struct DialHop {
    pub name: Arc<str>,
    pub landing: Weak<dyn ProxyAdapter>,
}

impl PartialEq for DialHop {
    fn eq(&self, other: &Self) -> bool {
        self.name == other.name
    }
}

/// Shared runtime services passed into outbound adapters when dialing.
#[derive(Clone)]
pub struct DialContext {
    pub dialer: Arc<Dialer>,
    pub resolver: Arc<DnsResolver>,
    proxy_dialer: Option<Arc<dyn ProxyDialer>>,
    upstream_proxy: Option<Arc<DialHop>>,
    visited_proxies: Vec<Arc<DialHop>>,
    pub(crate) brutal_socket: Option<Arc<Mutex<Option<BrutalSocket>>>>,
    pub(crate) enrollment: Option<EnrollmentDial>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) struct EnrollmentDial {
    pub identifier: [u8; 16],
    pub block_loopback: bool,
}

/// The routing context retained by a connection pool. The runtime itself owns the
/// configured adapters, so pooled connections must not keep that runtime alive.
#[derive(Clone)]
pub(crate) struct PooledDialContext {
    context: DialContext,
    runtime: Option<Weak<dyn ProxyDialer>>,
}

impl PooledDialContext {
    pub(crate) fn new(context: &DialContext) -> Self {
        let mut context = context.without_brutal_socket().into_owned();
        let runtime = context.proxy_dialer.take().as_ref().map(Arc::downgrade);
        Self { context, runtime }
    }

    pub(crate) fn matches(&self, context: &DialContext) -> bool {
        if self.context.dialer != context.dialer
            || !Arc::ptr_eq(&self.context.resolver, &context.resolver)
            || self.context.upstream_proxy != context.upstream_proxy
            || self.context.enrollment != context.enrollment
        {
            return false;
        }
        if context.upstream_proxy.is_none() {
            return true;
        }
        let same_runtime = match (&self.runtime, &context.proxy_dialer) {
            (Some(previous), Some(current)) => previous.ptr_eq(&Arc::downgrade(current)),
            (None, None) => true,
            _ => false,
        };
        same_runtime && self.context.visited_proxies == context.visited_proxies
    }

    pub(crate) fn context(&self) -> DialContext {
        DialContext {
            proxy_dialer: self.runtime.as_ref().and_then(Weak::upgrade),
            ..self.context.clone()
        }
    }

    #[cfg(any(feature = "proto-easytier", feature = "proto-zerotier"))]
    pub(crate) fn log(&self, level: LogLevel, message: String) {
        if let Some(runtime) = self.runtime.as_ref().and_then(Weak::upgrade) {
            runtime.log(level, message);
        }
    }
}

/// Dials through a named proxy in the active configuration.
pub trait ProxyDialer: Send + Sync {
    fn log(&self, _level: LogLevel, _message: String) {}

    fn unified_delay(&self) -> bool {
        false
    }

    fn dns_service(&self) -> Option<&DnsService> {
        None
    }

    fn track_tcp(&self, dial: TrackedStream, _metadata: Metadata) -> BoxedStream {
        dial.stream
    }

    fn custom_trust_certificates(&self) -> &[String] {
        &[]
    }

    fn dial<'a>(
        &'a self,
        name: &'a str,
        metadata: Metadata,
        context: &'a DialContext,
    ) -> BoxFuture<'a, io::Result<BoxedStream>>;

    fn dial_datagram<'a>(
        &'a self,
        name: &'a str,
        target: SocketAddr,
        context: &'a DialContext,
    ) -> BoxFuture<'a, io::Result<Box<dyn DatagramSocket>>>;

    fn check_provider_health<'a>(
        &'a self,
        _providers: &'a [String],
        _context: &'a DialContext,
    ) -> BoxFuture<'a, ()> {
        Box::pin(async {})
    }
}

impl DialContext {
    /// Creates a new [`DialContext`].
    #[must_use]
    pub fn new(dialer: Arc<Dialer>, resolver: Arc<DnsResolver>) -> Self {
        Self {
            dialer,
            resolver,
            proxy_dialer: None,
            upstream_proxy: None,
            visited_proxies: Vec::new(),
            brutal_socket: None,
            enrollment: None,
        }
    }

    #[must_use]
    pub fn with_proxy_dialer(mut self, dialer: Arc<dyn ProxyDialer>) -> Self {
        self.proxy_dialer = Some(dialer);
        self
    }

    pub(crate) fn custom_trust_certificates(&self) -> &[String] {
        self.proxy_dialer
            .as_deref()
            .map_or(&[], ProxyDialer::custom_trust_certificates)
    }

    pub(crate) fn dns_service(&self) -> DnsService {
        self.proxy_dialer
            .as_deref()
            .and_then(ProxyDialer::dns_service)
            .cloned()
            .unwrap_or_else(|| {
                let resolver = self.resolver.clone();
                Arc::new(move || Some(resolver.clone()))
            })
    }

    pub(crate) fn log(&self, level: LogLevel, message: impl FnOnce() -> String) {
        if let Some(runtime) = &self.proxy_dialer {
            runtime.log(level, message());
        }
    }

    #[cfg(all(test, any(native_tailscale, feature = "proto-zerotier")))]
    pub(crate) fn via_test_proxy(&self, name: &str) -> Self {
        self.via_proxy(&Arc::new(DialHop {
            name: name.into(),
            landing: Weak::<crate::outbound::RejectAdapter>::new(),
        }))
    }

    pub(crate) fn via_proxy(&self, hop: &Arc<DialHop>) -> Self {
        let mut context = self.clone();
        context.upstream_proxy = Some(hop.clone());
        context
    }

    pub(crate) fn landing(&self) -> Option<&Weak<dyn ProxyAdapter>> {
        self.visited_proxies.last().map(|hop| &hop.landing)
    }

    #[cfg(any(
        feature = "proto-wireguard",
        feature = "proto-easytier",
        native_tailscale
    ))]
    pub(crate) fn has_upstream_proxy(&self) -> bool {
        self.upstream_proxy.is_some()
    }

    pub(crate) fn capture_brutal_socket(&self, tcp: &TcpConnection) {
        if let Some(socket) = &self.brutal_socket {
            *socket.lock().unwrap() = tcp.capture_brutal_socket().ok();
        }
    }

    pub(crate) fn without_brutal_socket(&self) -> Cow<'_, Self> {
        if self.brutal_socket.is_none() {
            return Cow::Borrowed(self);
        }
        Cow::Owned(Self {
            brutal_socket: None,
            ..self.clone()
        })
    }

    pub(crate) async fn check_provider_health(&self, providers: &[String]) {
        if let Some(runtime) = &self.proxy_dialer {
            let context = Self::new(self.dialer.clone(), self.resolver.clone())
                .with_proxy_dialer(runtime.clone());
            runtime.check_provider_health(providers, &context).await;
        }
    }

    pub(crate) fn track_tcp(&self, dial: TrackedStream, metadata: Metadata) -> BoxedStream {
        match &self.proxy_dialer {
            Some(runtime) => runtime.track_tcp(dial, metadata),
            None => dial.stream,
        }
    }

    pub(crate) async fn dial_via_proxy(
        &self,
        host: &str,
        port: u16,
    ) -> io::Result<Option<BoxedStream>> {
        let Some((name, dialer, next)) = self.upstream("tcp", || (host.to_owned(), port))? else {
            return Ok(None);
        };
        let dst_ip = host.parse().ok();
        let metadata = Metadata {
            inbound_type: InboundType::Inner,
            dst_ip,
            host: if dst_ip.is_none() {
                host.to_owned()
            } else {
                String::new()
            },
            dst_port: port,
            ..Default::default()
        };
        dialer.dial(name, metadata, &next).await.map(Some)
    }

    pub(crate) async fn dial_datagram_via_proxy(
        &self,
        target: SocketAddr,
    ) -> io::Result<Option<Box<dyn DatagramSocket>>> {
        let Some((name, dialer, next)) =
            self.upstream("udp", || (target.ip().to_string(), target.port()))?
        else {
            return Ok(None);
        };
        dialer.dial_datagram(name, target, &next).await.map(Some)
    }

    fn upstream(
        &self,
        network: &'static str,
        target: impl FnOnce() -> (String, u16),
    ) -> io::Result<Option<(&str, &dyn ProxyDialer, Self)>> {
        let Some(hop) = &self.upstream_proxy else {
            return Ok(None);
        };
        let name = hop.name.as_ref();
        let failure = |error: io::Error| {
            mahoro_common::conn_trace::record_with(|| {
                let (target_host, target_port) = target();
                mahoro_common::conn_trace::TraceStage::DialerProxy {
                    via_proxy: name.to_owned(),
                    network,
                    target_host,
                    target_port,
                    outcome: "error",
                    duration_us: 0,
                    chain: Vec::new(),
                    error: Some(error.to_string()),
                }
            });
            error
        };
        if self.visited_proxies.contains(hop) {
            return Err(failure(io::Error::other(format!(
                "dialer-proxy cycle through {name}"
            ))));
        }
        let dialer = self.proxy_dialer.as_ref().ok_or_else(|| {
            failure(io::Error::new(
                io::ErrorKind::NotFound,
                format!("proxyName[{name}] not found"),
            ))
        })?;
        let mut next = self.clone();
        next.upstream_proxy = None;
        next.visited_proxies.push(hop.clone());
        Ok(Some((name, dialer.as_ref(), next)))
    }
}

tokio::task_local! {
    static COMPACT_RELAY: ();
}

/// Pin the tracking policy for the lifetime of an admitted flow, including
/// recursive dialer-proxy connections. Independent tasks default to full detail.
pub fn compact_relay<F: Future>(work: F) -> impl Future<Output = F::Output> {
    COMPACT_RELAY.scope((), work)
}

#[must_use]
pub fn tracking_details() -> bool {
    cfg!(feature = "embed") || COMPACT_RELAY.try_with(|_| ()).is_err()
}

pub(crate) fn display_chain(name: &str) -> Vec<String> {
    if tracking_details() {
        vec![name.to_owned()]
    } else {
        Vec::new()
    }
}

pub(crate) fn provider_chain(name: &str) -> Vec<String> {
    // Provider replacement still has to close the right flows without a UI.
    if !name.is_empty() || tracking_details() {
        vec![name.to_owned()]
    } else {
        Vec::new()
    }
}

/// A dial and its routing trace, taken from the same selected member generation.
pub struct TrackedStream {
    pub stream: BoxedStream,
    pub chain: Vec<String>,
    pub provider_chain: Vec<String>,
    /// 只由实际拨号的叶子设置，不能在连接建立后重新选择代理组成员。
    pub peer_is_destination: bool,
}

impl TrackedStream {
    pub fn record_destination(&self, metadata: &mut Metadata) -> Option<IpAddr> {
        let peer = self.stream.as_ref().remote_ip()?;
        metadata.remote_dst = peer.to_string();
        if self.peer_is_destination && !peer.is_unspecified() {
            metadata.dst_ip.get_or_insert(peer.to_canonical());
        }
        Some(peer)
    }

    pub fn append(&mut self, adapter: &(impl ProxyAdapter + ?Sized)) {
        if tracking_details() {
            self.chain.push(adapter.name().to_owned());
            self.provider_chain.push(adapter.provider_name().to_owned());
        } else if !adapter.provider_name().is_empty() {
            self.provider_chain.push(adapter.provider_name().to_owned());
        }
    }
}

/// A received packet's payload and source address.
pub type OwnedDatagram = (Vec<u8>, SocketAddr);

/// Borrowed datagram I/O for an unframed socket. The adapter retains ownership
/// of the socket and its loopback registration for the whole session.
#[derive(Clone, Copy)]
pub struct RawDatagram<'a> {
    pub(crate) socket: &'a tokio::net::UdpSocket,
    pub(crate) dual_stack: bool,
}

/// An outbound packet connection serving multiple destinations.
pub trait DatagramSocket: Send + Sync {
    /// Only bare UDP sockets can use this path. Wrappers keep their own
    /// framing, accounting and cancellation in `send_to` and `recv_from`.
    fn raw_datagram(&self) -> Option<RawDatagram<'_>> {
        None
    }
    /// Resolves destinations through this socket's outbound-specific resolver, when configured.
    fn resolve_target<'a>(
        &'a self,
        _metadata: &'a Metadata,
    ) -> Option<BoxFuture<'a, io::Result<SocketAddr>>> {
        None
    }

    fn send_to<'a>(
        &'a self,
        payload: &'a [u8],
        target: SocketAddr,
    ) -> BoxFuture<'a, io::Result<usize>>;

    /// Optional owned receive for a relay with a single reader. Raw sockets can
    /// borrow scratch space only during the read instead of across an idle wait.
    fn recv_owned(&self) -> Option<BoxFuture<'_, io::Result<OwnedDatagram>>> {
        None
    }

    /// Buffer length needed by `recv_from`, including any framing it decodes
    /// in place. Stream-backed adapters can carry full-length datagrams.
    fn recv_buffer_size(&self) -> usize {
        u16::MAX as usize
    }

    fn recv_from<'a>(
        &'a self,
        buffer: &'a mut [u8],
    ) -> BoxFuture<'a, io::Result<(usize, SocketAddr)>>;
}

pub async fn resolve_udp_target(
    resolver: &DnsResolver,
    metadata: &Metadata,
) -> io::Result<SocketAddr> {
    let ip = if let Some(ip) = metadata.dst_ip {
        ip
    } else {
        resolver
            .resolve_real_ip(&metadata.host)
            .await
            .map_err(io::Error::other)?
            .choose_ip(IpFamily::V4)
            .ok_or_else(|| io::Error::other("UDP destination did not resolve"))?
    };
    Ok(SocketAddr::new(ip.to_canonical(), metadata.dst_port))
}

/// Address family policy for a configured outbound.
#[derive(Clone, Copy, Debug, Default)]
pub enum DirectIpPreference {
    #[default]
    DualStack,
    Ipv4Only,
    Ipv6Only,
    PreferIpv4,
    PreferIpv6,
}

impl DirectIpPreference {
    pub(crate) fn from_config(value: &str) -> Self {
        match value.to_ascii_lowercase().as_str() {
            "ipv4" => Self::Ipv4Only,
            "ipv6" => Self::Ipv6Only,
            "ipv4-prefer" => Self::PreferIpv4,
            "ipv6-prefer" => Self::PreferIpv6,
            _ => Self::DualStack,
        }
    }

    pub(crate) fn only(self) -> Option<IpFamily> {
        match self {
            Self::Ipv4Only => Some(IpFamily::V4),
            Self::Ipv6Only => Some(IpFamily::V6),
            _ => None,
        }
    }

    pub(crate) fn preferred(self) -> Option<IpFamily> {
        match self {
            Self::PreferIpv4 => Some(IpFamily::V4),
            Self::PreferIpv6 => Some(IpFamily::V6),
            _ => None,
        }
    }
}

/// The selected adapter owns DNS policy for every uncached target on the association.
/// Tunnel-specific socket resolvers take precedence over this policy.
#[derive(Clone, Copy, Debug)]
pub enum UdpResolution {
    Main(DirectIpPreference),
    Direct(DirectIpPreference),
}

impl Default for UdpResolution {
    fn default() -> Self {
        Self::Main(DirectIpPreference::DualStack)
    }
}

impl UdpResolution {
    pub async fn resolve(
        self,
        resolver: &DnsResolver,
        metadata: &Metadata,
    ) -> io::Result<SocketAddr> {
        match self {
            Self::Main(preference) => {
                resolve_direct_udp_target(resolver, metadata, preference).await
            }
            Self::Direct(preference) => {
                let direct = resolver.direct();
                with_query_initiator(QueryInitiator::Direct, async {
                    // An IP rule can resolve the name before DIRECT is selected.
                    // Mapping/Hosts, literals and scoped endpoints are already final.
                    if let Some(direct) = direct
                        && metadata.dst_ip.is_some()
                        && !metadata.host.is_empty()
                        && metadata.scoped_destination().is_none()
                        && !matches!(metadata.dns_mode, DnsMode::Mapping | DnsMode::Hosts)
                    {
                        return resolve_udp_host(direct, metadata, preference).await;
                    }
                    resolve_direct_udp_target(direct.unwrap_or(resolver), metadata, preference)
                        .await
                })
                .await
            }
        }
    }
}

pub async fn resolve_direct_udp_target(
    resolver: &DnsResolver,
    metadata: &Metadata,
    preference: DirectIpPreference,
) -> io::Result<SocketAddr> {
    if let Some(scope) = metadata.scoped_destination() {
        return Ok(scoped_ipv6_socket(
            scope.address,
            &scope.zone,
            metadata.dst_port,
        ));
    }
    if let Some(ip) = metadata.dst_ip {
        return Ok(SocketAddr::new(ip.to_canonical(), metadata.dst_port));
    }
    resolve_udp_host(resolver, metadata, preference).await
}

async fn resolve_udp_host(
    resolver: &DnsResolver,
    metadata: &Metadata,
    preference: DirectIpPreference,
) -> io::Result<SocketAddr> {
    let address = match preference.only() {
        Some(family) => {
            resolver
                .resolve_real_ip_family(&metadata.host, family)
                .await
        }
        None => resolver.resolve_real_ip(&metadata.host).await,
    };
    let preferred = preference.preferred().unwrap_or(IpFamily::V4);
    address
        .map_err(io::Error::other)?
        .choose_socket_addr(preferred, metadata.dst_port)
        .ok_or_else(|| io::Error::other("UDP destination did not resolve"))
}

pub struct TrackedDatagram {
    pub socket: Box<dyn DatagramSocket>,
    pub destination: SocketAddr,
    /// 本地 DNS 劫持和丢弃型出站可用占位地址收发，不能把它展示为目标。
    pub destination_is_resolved: bool,
    pub resolution: UdpResolution,
    pub chain: Vec<String>,
    pub provider_chain: Vec<String>,
    pub remote_destination: String,
}

impl TrackedDatagram {
    pub fn record_destination(&mut self, metadata: &mut Metadata) {
        metadata.remote_dst = std::mem::take(&mut self.remote_destination);
        if self.destination_is_resolved {
            metadata
                .dst_ip
                .get_or_insert(self.destination.ip().to_canonical());
        }
    }

    pub(crate) fn new(
        adapter: &impl ProxyAdapter,
        socket: Box<dyn DatagramSocket>,
        destination: SocketAddr,
        resolution: UdpResolution,
        remote_destination: String,
    ) -> Self {
        Self {
            socket,
            destination,
            destination_is_resolved: adapter.proxy_type() != ProxyType::Dns
                && !destination.ip().is_unspecified(),
            resolution,
            chain: display_chain(adapter.name()),
            provider_chain: provider_chain(adapter.provider_name()),
            remote_destination,
        }
    }
}

pub(crate) fn discard_datagram(
    adapter: &impl ProxyAdapter,
    destination: SocketAddr,
) -> TrackedDatagram {
    TrackedDatagram::new(
        adapter,
        Box::new(DiscardDatagram),
        destination,
        Default::default(),
        String::new(),
    )
}

struct DiscardDatagram;

impl DatagramSocket for DiscardDatagram {
    fn recv_buffer_size(&self) -> usize {
        0
    }

    fn send_to<'a>(
        &'a self,
        payload: &'a [u8],
        _target: SocketAddr,
    ) -> BoxFuture<'a, io::Result<usize>> {
        Box::pin(async { Ok(payload.len()) })
    }

    fn recv_from<'a>(
        &'a self,
        _buffer: &'a mut [u8],
    ) -> BoxFuture<'a, io::Result<(usize, SocketAddr)>> {
        Box::pin(async { Err(io::ErrorKind::UnexpectedEof.into()) })
    }
}

/// Metadata fields a REMATCH outbound can replace before rules run again.
pub struct RematchTarget {
    pub name: Option<String>,
    pub sub_rule: Option<String>,
}

impl RematchTarget {
    /// Reads the optional rewrites. An explicitly empty value clears that field.
    pub fn from_config(proxy_name: &str, decoder: &StructureDecoder<'_>) -> Result<Self, String> {
        let string = |key| {
            decoder
                .get_string_opt(key)
                .map_err(|error| error.to_string())
        };
        let target = Self {
            name: string("target-rematch-name")?,
            sub_rule: string("target-sub-rule")?,
        };
        if target.name.is_none() && target.sub_rule.is_none() {
            return Err(format!(
                "rematch {proxy_name} requires at least one of target-rematch-name or target-sub-rule"
            ));
        }
        Ok(target)
    }
}

#[cfg(feature = "embed")]
struct RawDefinition(Box<[u8]>);

#[cfg(feature = "embed")]
impl std::fmt::Debug for RawDefinition {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("RawDefinition(<redacted>)")
    }
}

#[cfg(feature = "embed")]
impl DelayStore {
    pub(crate) fn watch_health(&self, signal: &Arc<crate::group::RouteSignal>) {
        let mut signals = self
            .route_signals
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        signals.retain(|weak| weak.strong_count() != 0);
        signals.push(Arc::downgrade(signal));
    }

    pub(crate) fn unwatch_health(&self, signal: &Arc<crate::group::RouteSignal>) {
        self.route_signals
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .retain(|weak| weak.as_ptr() != Arc::as_ptr(signal));
    }

    fn notify_health(&self) {
        self.route_signals
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .retain(|weak| {
                if let Some(signal) = weak.upgrade() {
                    signal.mark();
                    true
                } else {
                    false
                }
            });
    }

    // 各层适配器共享节点 ID 和 DelayStore，定义也只随节点保存一份。
    pub(crate) fn capture_definition(
        &self,
        map: &IndexMap<String, DynValue>,
    ) -> Result<(), String> {
        let bytes = serde_json::to_vec(map).map_err(|_| "cannot encode proxy definition")?;
        self.definition
            .set(RawDefinition(bytes.into_boxed_slice()))
            .map_err(|_| "proxy definition already initialized".to_owned())
    }
}

/// 仅显式授权操作可取出链接；日志和节点详情不得包含链接。
#[cfg(feature = "embed")]
#[derive(PartialEq, Eq)]
pub enum TailscaleLogin {
    Pending,
    Running,
    KeyConfigured,
    NeedsApproval,
    Authorize(String),
}

#[cfg(feature = "embed")]
impl std::fmt::Debug for TailscaleLogin {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Pending => "Pending",
            Self::Running => "Running",
            Self::KeyConfigured => "KeyConfigured",
            Self::NeedsApproval => "NeedsApproval",
            Self::Authorize(_) => "Authorize([redacted])",
        })
    }
}

#[cfg(feature = "embed")]
pub type TailscaleLoginStream =
    Pin<Box<dyn futures_util::Stream<Item = io::Result<TailscaleLogin>> + Send>>;

/// Unified async outbound proxy interface mirroring mihomo's `constant.ProxyAdapter`.
pub trait ProxyAdapter: Send + Sync {
    /// Unique proxy or group name.
    fn name(&self) -> &str;

    /// Protocol or group type.
    fn proxy_type(&self) -> ProxyType;

    /// Whether this adapter supports UDP relay.
    fn support_udp(&self) -> bool;

    fn support_smux(&self) -> bool {
        false
    }

    fn support_uot(&self) -> bool {
        false
    }

    /// Reports whether this route needs the DNS caller to resolve a destination to an IP.
    fn is_l3_protocol(&self, _metadata: &Metadata) -> bool {
        false
    }

    /// Returns the selected group member for routing inspection without touching the provider.
    fn unwrap_member(&self, _metadata: &Metadata) -> Option<Arc<dyn ProxyAdapter>> {
        None
    }

    fn rematch_target(&self) -> Option<&RematchTarget> {
        None
    }

    /// 订阅当前节点的登录状态和后续授权事件，不为登录另建节点。
    #[cfg(feature = "embed")]
    fn watch_tailscale_login<'a>(
        &'a self,
        _ctx: &'a DialContext,
    ) -> BoxFuture<'a, io::Result<TailscaleLoginStream>> {
        Box::pin(async { Err(io::Error::from(io::ErrorKind::Unsupported)) })
    }

    /// 等到有可操作的状态再返回；超时不取消节点注册。
    #[cfg(feature = "embed")]
    fn tailscale_login<'a>(
        &'a self,
        ctx: &'a DialContext,
    ) -> BoxFuture<'a, io::Result<TailscaleLogin>> {
        use futures_util::StreamExt;

        Box::pin(async move {
            tokio::time::timeout(Duration::from_secs(8), async {
                let mut events = self.watch_tailscale_login(ctx).await?;
                while let Some(event) = events.next().await {
                    match event? {
                        TailscaleLogin::Pending => {}
                        state => return Ok(state),
                    }
                }
                Err(io::Error::from(io::ErrorKind::NotConnected))
            })
            .await
            .unwrap_or(Ok(TailscaleLogin::Pending))
        })
    }

    /// Queries the outbound's own DNS service, if it has one.
    fn exchange_dns<'a>(
        &'a self,
        _request: &'a Message,
        _ctx: &'a DialContext,
    ) -> BoxFuture<'a, io::Result<Message>> {
        Box::pin(async { Err(io::Error::from(io::ErrorKind::Unsupported)) })
    }

    /// Dials an outbound TCP stream to `metadata`'s destination.
    fn dial_tcp<'a>(
        &'a self,
        metadata: &'a Metadata,
        ctx: &'a DialContext,
    ) -> BoxFuture<'a, io::Result<BoxedStream>>;

    fn dial_datagram<'a>(
        &'a self,
        _metadata: &'a Metadata,
        _ctx: &'a DialContext,
    ) -> BoxFuture<'a, io::Result<TrackedDatagram>> {
        Box::pin(async {
            Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "UDP relay is unavailable for this adapter",
            ))
        })
    }

    fn dial_tracked<'a>(
        &'a self,
        metadata: &'a Metadata,
        ctx: &'a DialContext,
    ) -> BoxFuture<'a, io::Result<TrackedStream>> {
        Box::pin(async move {
            let stream = self.dial_tcp(metadata, ctx).await?;
            Ok(TrackedStream {
                stream,
                chain: display_chain(self.name()),
                provider_chain: provider_chain(self.provider_name()),
                peer_is_destination: self.is_l3_protocol(metadata),
            })
        })
    }

    fn provider_name(&self) -> &str {
        ""
    }

    fn dialer_proxy(&self) -> Option<&str> {
        None
    }

    /// 供控制器读取的订阅节点字段；嵌入模式只保留控制器使用的标量。
    fn definition(&self) -> Option<&IndexMap<String, DynValue>> {
        None
    }

    /// 节点解析时的紧凑 JSON，已应用本轮订阅覆盖。内置节点与组返回 `None`。
    /// 借用与当前节点同寿命，可能含认证信息，不得写入日志或控制器响应。
    #[cfg(feature = "embed")]
    fn raw_definition(&self) -> Option<&[u8]> {
        Some(&self.delay_store()?.definition.get()?.0)
    }

    fn members(&self) -> Option<crate::provider::ProxySnapshot> {
        None
    }

    /// Opt-in automatic selection at the named dialer-proxy boundary.
    fn scheduler(&self) -> Option<crate::group::Scheduler<'_>> {
        None
    }

    fn test_url(&self) -> Option<&str> {
        None
    }

    /// 手选组未指定地址时沿用上层或提供方的检查，不用默认测速地址覆盖它。
    #[cfg(feature = "embed")]
    fn health_check_url(&self) -> Option<&str> {
        let url = self.test_url().filter(|url| !url.is_empty())?;
        match self.proxy_type() {
            ProxyType::Selector if url != crate::group::DEFAULT_TEST_URL => Some(url),
            ProxyType::UrlTest | ProxyType::Fallback | ProxyType::Smart => Some(url),
            _ => None,
        }
    }

    /// Resolves the ordered proxy chain (leaf proxy first, outer group last) for `metadata`.
    fn chain(&self, _metadata: &Metadata) -> Vec<String> {
        vec![self.name().to_string()]
    }

    /// Records a latency measurement (`0` indicates failure).
    fn record_delay(&self, delay_ms: u16) {
        if let Some(store) = self.delay_store() {
            store.push(delay_ms);
        }
    }

    /// Returns recent latency measurements.
    fn delay_history(&self) -> Vec<DelayHistory> {
        self.delay_store()
            .map_or_else(Vec::new, DelayStore::history)
    }

    fn delay_store(&self) -> Option<&DelayStore> {
        None
    }

    fn id(&self) -> uuid::Uuid {
        self.delay_store()
            .map_or_else(uuid::Uuid::nil, |store| store.id)
    }

    fn fixed(&self) -> Option<String> {
        None
    }

    /// Returns whether the proxy is considered alive.
    fn alive(&self) -> bool {
        self.delay_store().is_none_or(DelayStore::alive)
    }

    /// Uses the health result for this URL when it has been tested.
    fn alive_for_url(&self, url: &str) -> bool {
        self.delay_store()
            .and_then(|store| store.last_delay_for_url(url))
            .map_or_else(|| self.alive(), |delay| delay != 0)
    }

    /// Returns the currently selected member name if this adapter is a proxy group.
    fn now(&self) -> Option<String> {
        None
    }

    /// Returns all member names if this adapter is a proxy group.
    fn all(&self) -> Option<Vec<String>> {
        None
    }

    /// 建立自动组选路基线。后续按实例变化合并通知，收到后重新读取实际成员。
    /// 不要在调用组方法时持有接收器的借用。
    #[cfg(feature = "embed")]
    fn route_updates(&self) -> Option<tokio::sync::watch::Receiver<()>> {
        None
    }

    /// 每个自动组由宿主并行驱动一份，丢弃 future 即停止；只等健康事件和一次性缓存到期。
    #[cfg(feature = "embed")]
    fn watch_route_health(&self) -> Option<BoxFuture<'_, ()>> {
        None
    }

    /// 提供方替换成员后调用，重新绑定健康通知，不强制清除选路缓存。
    #[cfg(feature = "embed")]
    fn refresh_route_members(&self) {}

    /// 在转发前恢复配置保存的名称。允许提供方尚未加载，不触发测速或持久化。
    #[cfg(feature = "embed")]
    fn restore_selection(&self, _target: &str) -> Result<(), String> {
        Err("proxy does not support restoring selections".to_owned())
    }

    /// 手动切换需校验当前成员；自动组用空名称解除固定。
    fn select(&self, _name: &str) -> Result<(), String> {
        Err(format!(
            "proxy `{}` ({}) does not support manual selection",
            self.name(),
            self.proxy_type().as_str()
        ))
    }

    /// Applies a manual selection and returns a probe when the selected member needs one.
    fn select_with_probe(
        &self,
        name: &str,
        _ctx: &DialContext,
    ) -> Result<Option<BoxFuture<'static, ()>>, String> {
        self.select(name)?;
        Ok(None)
    }

    /// Builds the `/proxies` API JSON snapshot for this adapter.
    fn info(&self) -> ProxyInfo {
        ProxyInfo {
            name: self.name().to_string(),
            proxy_type: self.proxy_type(),
            udp: self.support_udp(),
            tfo: false,
            mptcp: false,
            xudp: false,
            smux: self.support_smux(),
            uot: self.support_uot(),
            alive: self.alive(),
            history: self.delay_history(),
            now: self.now(),
            all: self.all(),
            hidden: false,
            icon: String::new(),
        }
    }
}

/// Measures HTTP round-trip latency (in milliseconds) to `url` through `adapter`,
/// recording the result into `adapter`'s delay history (`GET /proxies/:name/delay`).
pub async fn url_test_delay(
    adapter: &dyn ProxyAdapter,
    ctx: &DialContext,
    url: &str,
    timeout: Duration,
) -> io::Result<u16> {
    url_test_delay_expected(adapter, ctx, url, timeout, &[]).await
}

pub async fn url_test_delay_expected(
    adapter: &dyn ProxyAdapter,
    ctx: &DialContext,
    url: &str,
    timeout: Duration,
    expected: &[RangeInclusive<u16>],
) -> io::Result<u16> {
    run_url_test(adapter, ctx, url, timeout, expected, None)
        .await
        .map(|(delay, _)| delay)
}

#[cfg(feature = "embed")]
tokio::task_local! {
    pub(crate) static URL_TEST: ();
}

/// 主动取消返回 Interrupted，不记录样本；超时和拨号失败仍记入历史。
#[cfg(feature = "embed")]
pub async fn url_test_delay_expected_cancellable(
    adapter: &dyn ProxyAdapter,
    ctx: &DialContext,
    url: &str,
    timeout: Duration,
    expected: &[RangeInclusive<u16>],
    cancel: &tokio_util::sync::CancellationToken,
) -> io::Result<u16> {
    run_url_test(adapter, ctx, url, timeout, expected, Some(cancel))
        .await
        .map(|(delay, _)| delay)
}

/// 返回本次请求的状态匹配结果，不回读可能已被并发测速覆盖的历史。
#[cfg(feature = "embed")]
pub async fn url_test_health(
    adapter: &dyn ProxyAdapter,
    ctx: &DialContext,
    url: &str,
    timeout: Duration,
    expected: &[RangeInclusive<u16>],
) -> bool {
    run_url_test(adapter, ctx, url, timeout, expected, None)
        .await
        .is_ok_and(|(_, alive)| alive)
}

async fn run_url_test(
    adapter: &dyn ProxyAdapter,
    ctx: &DialContext,
    url: &str,
    timeout: Duration,
    expected: &[RangeInclusive<u16>],
    cancel: Option<&tokio_util::sync::CancellationToken>,
) -> io::Result<(u16, bool)> {
    crate::group::probe(async {
        let measure = delay::measure(adapter, ctx, url, timeout);
        #[cfg(feature = "embed")]
        let measure = URL_TEST.scope((), mahoro_dns::resolver::isolated_request(measure));
        let result = if let Some(cancel) = cancel {
            tokio::select! {
                biased;
                () = cancel.cancelled() => return Err(io::ErrorKind::Interrupted.into()),
                result = measure => {
                    if cancel.is_cancelled() {
                        return Err(io::ErrorKind::Interrupted.into());
                    }
                    result
                }
            }
        } else {
            measure.await
        };
        let delay = result.as_ref().map_or(0, |&(_, delay)| delay);
        let alive = result.as_ref().is_ok_and(|&(status, _)| {
            expected.is_empty() || expected.iter().any(|range| range.contains(&status))
        });
        if let Some(store) = adapter.delay_store() {
            store.push_probe(url, delay, if alive { delay } else { 0 });
        } else {
            adapter.record_delay(delay);
        }
        result.map(|(_, delay)| (delay, alive))
    })
    .await
}

fn parse_http_url(url: &str) -> io::Result<(bool, String, u16, String)> {
    let (use_tls, rest, default_port) = if let Some(r) = url.strip_prefix("https://") {
        (true, r, 443)
    } else if let Some(r) = url.strip_prefix("http://") {
        (false, r, 80)
    } else {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("unsupported URL scheme for delay test: {url}"),
        ));
    };
    let (authority, path) = match rest.split_once('/') {
        Some((a, p)) => (a, format!("/{p}")),
        None => (rest, "/".to_string()),
    };
    let (host, port) = if let Some(stripped) = authority.strip_prefix('[') {
        let (h, after) = stripped
            .split_once(']')
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "invalid IPv6 URL"))?;
        let p = after
            .strip_prefix(':')
            .map(|s| s.parse::<u16>())
            .transpose()
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "invalid URL port"))?
            .unwrap_or(default_port);
        (h.to_string(), p)
    } else if let Some((h, p_str)) = authority.rsplit_once(':') {
        let p = p_str
            .parse::<u16>()
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "invalid URL port"))?;
        (h.to_string(), p)
    } else {
        (authority.to_string(), default_port)
    };
    Ok((use_tls, host, port, path))
}
