//! Named outbound dialing and statistics for the proxy's transport connection.

use std::collections::{HashMap, HashSet};
use std::future::Future;
use std::io::{self, IoSlice};
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, OnceLock};
use std::task::{Context, Poll, ready};

use arc_swap::ArcSwap;
use foldhash::fast::RandomState as FastRandomState;
use indexmap::IndexMap;
use mahoro_common::constant::LogLevel;
use mahoro_common::metadata::{InboundType, Metadata, Network};
use mahoro_outbound::adapter::{
    BoxFuture, BoxedStream, DatagramSocket, DialContext, DnsService, ProxyAdapter, ProxyDialer,
    TrackedDatagram, TrackedStream, with_pending_handshake, with_remote_ip,
};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::{Notify, futures::OwnedNotified, mpsc};

use crate::proxy_provider::ProxyProviders;
use crate::stats::{ConnectionManager, ConnectionTracker, NewTrackerParams};
use crate::tunnel::MatchOutcome;

/// Immutable proxy table published via `ArcSwap` for wait-free hot-path lookups
/// while preserving `IndexMap` insertion order for controller snapshots.
pub(crate) struct ProxyMap {
    ordered: IndexMap<String, Arc<dyn ProxyAdapter>>,
    by_name: HashMap<Box<str>, Arc<dyn ProxyAdapter>, FastRandomState>,
}

impl ProxyMap {
    pub(crate) fn new(ordered: IndexMap<String, Arc<dyn ProxyAdapter>>) -> Self {
        let mut by_name =
            HashMap::with_capacity_and_hasher(ordered.len(), FastRandomState::default());
        for (name, adapter) in &ordered {
            by_name.insert(name.as_str().into(), Arc::clone(adapter));
        }
        Self { ordered, by_name }
    }

    #[inline]
    pub(crate) fn get(&self, name: &str) -> Option<&Arc<dyn ProxyAdapter>> {
        self.by_name.get(name)
    }

    pub(crate) fn ordered(&self) -> &IndexMap<String, Arc<dyn ProxyAdapter>> {
        &self.ordered
    }
}

pub(crate) struct RuntimeProxyDialer {
    pub(crate) proxies: ArcSwap<ProxyMap>,
    pub(crate) providers: OnceLock<Arc<ProxyProviders>>,
    pub(crate) stats: Arc<ConnectionManager>,
    pub(crate) unified_delay: AtomicBool,
    pub(crate) custom_trust_certificates: OnceLock<Vec<String>>,
    pub(crate) dns_service: OnceLock<DnsService>,
    pub(crate) logs: OnceLock<mpsc::Sender<(LogLevel, String)>>,
}

pub(crate) fn validate_upstreams(
    proxies: &IndexMap<String, Arc<dyn ProxyAdapter>>,
) -> Result<(), String> {
    let mut upstreams = IndexMap::new();
    for (name, proxy) in proxies {
        if let Some(upstream) = proxy.dialer_proxy() {
            if !proxies.contains_key(upstream) {
                return Err(format!(
                    "proxy [{name}] dialer-proxy [{upstream}] not found"
                ));
            }
            upstreams.insert(name.as_str(), upstream);
        }
    }
    let mut done = HashSet::new();
    for &name in upstreams.keys() {
        let mut current = name;
        let mut path = HashSet::new();
        while let Some(&next) = upstreams.get(current) {
            if done.contains(current) {
                break;
            }
            if !path.insert(current) {
                return Err(format!(
                    "proxy [{name}] has circular dialer-proxy dependency"
                ));
            }
            current = next;
        }
        done.extend(path);
    }
    Ok(())
}

impl ProxyDialer for RuntimeProxyDialer {
    fn unified_delay(&self) -> bool {
        self.unified_delay.load(Ordering::Acquire)
    }

    fn dns_service(&self) -> Option<&DnsService> {
        self.dns_service.get()
    }

    fn log(&self, level: LogLevel, message: String) {
        self.log_formatted(level, "{}", || message);
    }

    fn track_tcp(&self, dial: TrackedStream, metadata: Metadata) -> BoxedStream {
        self.stats.track_stream(dial, metadata, None)
    }

    fn custom_trust_certificates(&self) -> &[String] {
        self.custom_trust_certificates
            .get()
            .map_or(&[], Vec::as_slice)
    }

    fn dial<'a>(
        &'a self,
        name: &'a str,
        metadata: Metadata,
        context: &'a DialContext,
    ) -> BoxFuture<'a, io::Result<BoxedStream>> {
        Box::pin(async move {
            mahoro_common::notes::proxy("dialer-proxy", name);
            let trace_start = mahoro_common::conn_trace::is_active().then(std::time::Instant::now);
            let target_host = trace_start.map(|_| {
                if !metadata.host.is_empty() {
                    metadata.host.clone()
                } else {
                    metadata.dst_ip.map(|ip| ip.to_string()).unwrap_or_default()
                }
            });
            let target_port = metadata.dst_port;
            let adapter = match self.proxy(name) {
                Ok(adapter) => adapter,
                Err(error) => {
                    if let Some(start) = trace_start {
                        mahoro_common::conn_trace::record_with(|| {
                            mahoro_common::conn_trace::TraceStage::DialerProxy {
                                via_proxy: name.to_owned(),
                                network: "tcp",
                                target_host: target_host.unwrap_or_default(),
                                target_port,
                                outcome: "error",
                                duration_us: start.elapsed().as_micros() as u64,
                                chain: Vec::new(),
                                error: Some(error.to_string()),
                            }
                        });
                    }
                    return Err(error);
                }
            };
            let result = match adapter.scheduler() {
                Some(policy) => policy.dial(adapter.as_ref(), &metadata, context).await,
                None => adapter.dial_tracked(&metadata, context).await,
            };
            if let Some(start) = trace_start {
                let duration_us = start.elapsed().as_micros() as u64;
                match &result {
                    Ok(dial) => {
                        let chain = dial.chain.clone();
                        mahoro_common::conn_trace::record_with(|| {
                            mahoro_common::conn_trace::TraceStage::DialerProxy {
                                via_proxy: name.to_owned(),
                                network: "tcp",
                                target_host: target_host.unwrap_or_default(),
                                target_port,
                                outcome: "ok",
                                duration_us,
                                chain,
                                error: None,
                            }
                        });
                    }
                    Err(error) => {
                        mahoro_common::conn_trace::record_with(|| {
                            mahoro_common::conn_trace::TraceStage::DialerProxy {
                                via_proxy: name.to_owned(),
                                network: "tcp",
                                target_host: target_host.unwrap_or_default(),
                                target_port,
                                outcome: "error",
                                duration_us,
                                chain: Vec::new(),
                                error: Some(error.to_string()),
                            }
                        });
                    }
                }
            }
            let dial = result?;
            Ok(self.stats.track_stream(dial, metadata, None))
        })
    }

    fn dial_datagram<'a>(
        &'a self,
        name: &'a str,
        target: SocketAddr,
        context: &'a DialContext,
    ) -> BoxFuture<'a, io::Result<Box<dyn DatagramSocket>>> {
        Box::pin(async move {
            mahoro_common::notes::proxy("dialer-proxy", name);
            let trace_start = mahoro_common::conn_trace::is_active().then(std::time::Instant::now);
            let adapter = match self.proxy(name) {
                Ok(adapter) => adapter,
                Err(error) => {
                    if let Some(start) = trace_start {
                        mahoro_common::conn_trace::record_with(|| {
                            mahoro_common::conn_trace::TraceStage::DialerProxy {
                                via_proxy: name.to_owned(),
                                network: "udp",
                                target_host: target.ip().to_string(),
                                target_port: target.port(),
                                outcome: "error",
                                duration_us: start.elapsed().as_micros() as u64,
                                chain: Vec::new(),
                                error: Some(error.to_string()),
                            }
                        });
                    }
                    return Err(error);
                }
            };
            let metadata = Metadata {
                inbound_type: InboundType::Inner,
                network: Network::Udp,
                dst_ip: Some(target.ip()),
                dst_port: target.port(),
                ..Default::default()
            };
            let result = match adapter.scheduler() {
                Some(policy) => {
                    policy
                        .dial_datagram(adapter.as_ref(), &metadata, context)
                        .await
                }
                None => adapter.dial_datagram(&metadata, context).await,
            };
            if let Some(start) = trace_start {
                let duration_us = start.elapsed().as_micros() as u64;
                match &result {
                    Ok(dial) => {
                        let chain = dial.chain.clone();
                        mahoro_common::conn_trace::record_with(|| {
                            mahoro_common::conn_trace::TraceStage::DialerProxy {
                                via_proxy: name.to_owned(),
                                network: "udp",
                                target_host: target.ip().to_string(),
                                target_port: target.port(),
                                outcome: "ok",
                                duration_us,
                                chain,
                                error: None,
                            }
                        });
                    }
                    Err(error) => {
                        mahoro_common::conn_trace::record_with(|| {
                            mahoro_common::conn_trace::TraceStage::DialerProxy {
                                via_proxy: name.to_owned(),
                                network: "udp",
                                target_host: target.ip().to_string(),
                                target_port: target.port(),
                                outcome: "error",
                                duration_us,
                                chain: Vec::new(),
                                error: Some(error.to_string()),
                            }
                        });
                    }
                }
            }
            let dial = result?;
            Ok(self.stats.track_datagram(dial, metadata, None))
        })
    }

    fn check_provider_health<'a>(
        &'a self,
        providers: &'a [String],
        context: &'a DialContext,
    ) -> BoxFuture<'a, ()> {
        Box::pin(async move {
            let Some(registry) = self.providers.get() else {
                return;
            };
            let mut checks = futures_util::stream::FuturesUnordered::new();
            for provider in providers.iter().filter_map(|name| registry.get(name)) {
                checks.push(provider.automatic_health_check(context));
            }
            while futures_util::StreamExt::next(&mut checks).await.is_some() {}
        })
    }
}

// 模板和格式化参数在同一处定义。未安装日志出口时不构造字符串。
macro_rules! runtime_log {
    ($runtime:expr, $level:expr, $template:literal $(, $arg:expr)* $(,)?) => {
        $runtime.log_formatted($level, $template, || format!($template $(, $arg)*))
    };
}

pub(crate) use runtime_log;

impl RuntimeProxyDialer {
    pub(crate) fn log_formatted(
        &self,
        level: LogLevel,
        template: &'static str,
        render: impl FnOnce() -> String,
    ) {
        #[cfg(not(feature = "embed"))]
        let _ = template;
        if let Some(logs) = self.logs.get() {
            let message = render();
            #[cfg(feature = "embed")]
            crate::logging::emit_log(level, template, &message);
            let _ = logs.try_send((level, message));
        } else {
            #[cfg(feature = "embed")]
            crate::logging::with_observer(level, |callback| {
                callback(crate::logging::LogRecord {
                    level,
                    template,
                    message: &render(),
                });
            });
        }
    }

    fn proxy(&self, name: &str) -> io::Result<Arc<dyn ProxyAdapter>> {
        self.proxies.load().get(name).cloned().ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::NotFound,
                format!("proxyName[{name}] not found"),
            )
        })
    }
}

impl ConnectionManager {
    // 显式规则拨号是顶层连接；dialer-proxy 和 DNS 的传输层连接不能重复累计流量。
    fn register_outbound(
        self: &Arc<Self>,
        metadata: Metadata,
        chains: Vec<String>,
        provider_chains: Vec<String>,
        route: Option<MatchOutcome>,
    ) -> Arc<ConnectionTracker> {
        let push_to_manager = route.is_some();
        let (rule, rule_payload) = route
            .map(|m| (m.rule_name, m.rule_payload))
            .unwrap_or_default();
        self.track(NewTrackerParams {
            metadata,
            chains,
            provider_chains,
            rule,
            rule_payload,
            initial_upload: 0,
            initial_download: 0,
            push_to_manager,
        })
    }

    pub(crate) fn track_stream(
        self: &Arc<Self>,
        dial: TrackedStream,
        mut metadata: Metadata,
        route: Option<MatchOutcome>,
    ) -> BoxedStream {
        let peer = dial.stream.as_ref().remote_ip();
        let pending_handshake = dial.stream.as_ref().needs_handshake();
        if let Some(ip) = peer {
            metadata.remote_dst = ip.to_string();
        }
        let tracker = self.register_outbound(metadata, dial.chain, dial.provider_chain, route);
        let close = Arc::new(Notify::new());
        let read_close = Box::pin(close.clone().notified_owned());
        let write_close = Box::pin(close.clone().notified_owned());
        tracker.set_on_close(move || close.notify_waiters());
        let stream = TrackedProxyStream {
            stream: dial.stream,
            tracker,
            read_close,
            write_close,
        };
        if pending_handshake {
            with_pending_handshake(Box::new(stream), peer)
        } else {
            with_remote_ip(Box::new(stream), peer)
        }
    }

    pub(crate) fn track_datagram(
        self: &Arc<Self>,
        dial: TrackedDatagram,
        mut metadata: Metadata,
        route: Option<MatchOutcome>,
    ) -> Box<dyn DatagramSocket> {
        metadata.remote_dst = dial.remote_destination;
        let tracker = self.register_outbound(metadata, dial.chain, dial.provider_chain, route);
        let close = Arc::new(Notify::new());
        let signal = close.clone();
        tracker.set_on_close(move || signal.notify_waiters());
        Box::new(TrackedProxyDatagram {
            socket: dial.socket,
            tracker,
            close,
        })
    }
}

struct TrackedProxyDatagram {
    socket: Box<dyn DatagramSocket>,
    tracker: Arc<ConnectionTracker>,
    close: Arc<Notify>,
}

impl TrackedProxyDatagram {
    async fn cancelled(&self) -> io::Error {
        let closed = self.close.notified();
        if !self.tracker.is_closed() {
            closed.await;
        }
        io::Error::new(
            io::ErrorKind::ConnectionAborted,
            "proxy datagram session closed",
        )
    }
}

impl DatagramSocket for TrackedProxyDatagram {
    fn recv_buffer_size(&self) -> usize {
        self.socket.recv_buffer_size()
    }

    fn send_to<'a>(
        &'a self,
        payload: &'a [u8],
        target: SocketAddr,
    ) -> BoxFuture<'a, io::Result<usize>> {
        Box::pin(async move {
            let size = tokio::select! {
                biased;
                err = self.cancelled() => return Err(err),
                sent = self.socket.send_to(payload, target) => sent?,
            };
            self.tracker.record_upload(size as i64);
            Ok(size)
        })
    }

    fn recv_from<'a>(
        &'a self,
        buffer: &'a mut [u8],
    ) -> BoxFuture<'a, io::Result<(usize, SocketAddr)>> {
        Box::pin(async move {
            let (size, source) = tokio::select! {
                biased;
                err = self.cancelled() => return Err(err),
                received = self.socket.recv_from(buffer) => received?,
            };
            self.tracker.record_download(size as i64);
            Ok((size, source))
        })
    }
}

impl Drop for TrackedProxyDatagram {
    fn drop(&mut self) {
        self.tracker.close();
    }
}

struct TrackedProxyStream {
    stream: BoxedStream,
    tracker: Arc<ConnectionTracker>,
    read_close: Pin<Box<OwnedNotified>>,
    write_close: Pin<Box<OwnedNotified>>,
}

impl TrackedProxyStream {
    fn check_closed(
        tracker: &ConnectionTracker,
        close: Pin<&mut OwnedNotified>,
        cx: &mut Context<'_>,
    ) -> io::Result<()> {
        if tracker.is_closed() || close.poll(cx).is_ready() {
            return Err(io::Error::new(
                io::ErrorKind::ConnectionAborted,
                "proxy connection closed",
            ));
        }
        Ok(())
    }
}

impl Drop for TrackedProxyStream {
    fn drop(&mut self) {
        self.tracker.close();
    }
}

impl AsyncRead for TrackedProxyStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buffer: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let stream = self.get_mut();
        Self::check_closed(&stream.tracker, stream.read_close.as_mut(), cx)?;
        let before = buffer.filled().len();
        ready!(Pin::new(&mut stream.stream).poll_read(cx, buffer))?;
        stream
            .tracker
            .record_download((buffer.filled().len() - before) as i64);
        Poll::Ready(Ok(()))
    }
}

impl AsyncWrite for TrackedProxyStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<io::Result<usize>> {
        let stream = self.get_mut();
        Self::check_closed(&stream.tracker, stream.write_close.as_mut(), cx)?;
        let written = ready!(Pin::new(&mut stream.stream).poll_write(cx, bytes))?;
        stream.tracker.record_upload(written as i64);
        Poll::Ready(Ok(written))
    }

    fn poll_write_vectored(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buffers: &[IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        let stream = self.get_mut();
        Self::check_closed(&stream.tracker, stream.write_close.as_mut(), cx)?;
        let written = ready!(Pin::new(&mut stream.stream).poll_write_vectored(cx, buffers))?;
        stream.tracker.record_upload(written as i64);
        Poll::Ready(Ok(written))
    }

    fn is_write_vectored(&self) -> bool {
        self.stream.is_write_vectored()
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let stream = self.get_mut();
        Self::check_closed(&stream.tracker, stream.write_close.as_mut(), cx)?;
        Pin::new(&mut stream.stream).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_shutdown(cx)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::{TcpListener, TcpStream};

    #[tokio::test]
    async fn tracking_preserves_vectored_writes_and_excludes_inner_bytes_from_totals() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let client = TcpStream::connect(listener.local_addr().unwrap())
            .await
            .unwrap();
        let (mut peer, _) = listener.accept().await.unwrap();
        let runtime = RuntimeProxyDialer {
            proxies: ArcSwap::from_pointee(ProxyMap::new(IndexMap::new())),
            providers: OnceLock::new(),
            stats: ConnectionManager::new(),
            unified_delay: AtomicBool::new(false),
            custom_trust_certificates: OnceLock::new(),
            dns_service: OnceLock::new(),
            logs: OnceLock::new(),
        };
        let mut stream = runtime.stats.track_stream(
            TrackedStream {
                stream: Box::new(client),
                chain: vec!["upstream".into()],
                provider_chain: Vec::new(),
            },
            Metadata::default(),
            None,
        );
        assert!(stream.is_write_vectored());
        let parts = [IoSlice::new(b"first"), IoSlice::new(b"second")];
        assert_eq!(stream.write_vectored(&parts).await.unwrap(), 11);

        let mut received = [0; 11];
        peer.read_exact(&mut received).await.unwrap();
        assert_eq!(&received, b"firstsecond");
        let snapshot = runtime.stats.snapshot();
        assert_eq!(snapshot.connections[0].upload, 11);
        assert_eq!(runtime.stats.total(), (0, 0));

        assert!(
            runtime
                .stats
                .close_connection(&snapshot.connections[0].id.to_string())
        );
        let err = stream.write_vectored(&parts).await.unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::ConnectionAborted);
        assert!(runtime.stats.is_empty());
    }
}
