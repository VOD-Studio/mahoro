//! Inbound TCP dispatch, SNI sniffing, outbound dial retry, and relay lifecycle.

use std::io;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;

use mahoro_common::buffer_pool::PooledBuffer;
use mahoro_common::conn_trace::{FlowMetadataInit, FlowStatus, FlowTraceGuard, TraceStage};
use mahoro_common::metadata::{InboundType, Metadata, Network};
use mahoro_transport::tlsmirror::enrollment;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::Notify;

use crate::dial_retry::DialRetry;
use crate::stats::{ConnectionTracker, NewTrackerParams};

use super::Tunnel;
use super::relay::{RELAY_BUF_SIZE, relay_bidirectional};

pub(super) const FIRST_PAYLOAD_TIMEOUT: Duration = Duration::from_millis(200);
pub(super) const FIRST_PAYLOAD_LIMIT: usize = 4096;

struct CloseTrackerOnDrop<'a>(&'a ConnectionTracker);

impl Drop for CloseTrackerOnDrop<'_> {
    fn drop(&mut self) {
        self.0.close();
    }
}

pub(super) trait DynInboundStream: AsyncRead + AsyncWrite + Unpin + Send {}

impl<T: AsyncRead + AsyncWrite + Unpin + Send> DynInboundStream for T {}

pub(super) enum InboundStream<'a> {
    Tcp(TcpStream),
    Dyn(&'a mut dyn DynInboundStream),
}

async fn prefetch_during<T>(
    read: &mut (impl Future<Output = Vec<u8>> + Unpin),
    prefix: &mut Option<Vec<u8>>,
    operation: impl Future<Output = T>,
) -> T {
    if prefix.is_some() {
        return operation.await;
    }
    tokio::pin!(operation);
    tokio::select! {
        biased;
        bytes = read => {
            *prefix = Some(bytes);
            operation.await
        }
        result = &mut operation => result,
    }
}

impl InboundStream<'_> {
    async fn first_payload(&mut self) -> Vec<u8> {
        tokio::time::timeout(FIRST_PAYLOAD_TIMEOUT, async {
            if let Self::Tcp(stream) = self
                && stream.readable().await.is_err()
            {
                return Vec::new();
            }
            let mut prefix = Vec::with_capacity(FIRST_PAYLOAD_LIMIT);
            let _ = self
                .take(FIRST_PAYLOAD_LIMIT as u64)
                .read_buf(&mut prefix)
                .await;
            prefix
        })
        .await
        .unwrap_or_default()
    }

    #[cfg(any(target_os = "linux", target_os = "android"))]
    fn as_tcp(&self) -> Option<&TcpStream> {
        match self {
            Self::Tcp(stream) => Some(stream),
            Self::Dyn(_) => None,
        }
    }
}

impl AsyncRead for InboundStream<'_> {
    fn poll_read(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Tcp(stream) => std::pin::Pin::new(stream).poll_read(cx, buf),
            Self::Dyn(stream) => std::pin::Pin::new(&mut **stream).poll_read(cx, buf),
        }
    }
}

impl AsyncWrite for InboundStream<'_> {
    fn poll_write(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<io::Result<usize>> {
        match self.get_mut() {
            Self::Tcp(stream) => std::pin::Pin::new(stream).poll_write(cx, buf),
            Self::Dyn(stream) => std::pin::Pin::new(&mut **stream).poll_write(cx, buf),
        }
    }

    fn poll_flush(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Tcp(stream) => std::pin::Pin::new(stream).poll_flush(cx),
            Self::Dyn(stream) => std::pin::Pin::new(&mut **stream).poll_flush(cx),
        }
    }

    fn poll_shutdown(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Tcp(stream) => std::pin::Pin::new(stream).poll_shutdown(cx),
            Self::Dyn(stream) => std::pin::Pin::new(&mut **stream).poll_shutdown(cx),
        }
    }
}

impl Tunnel {
    /// Handles an accepted inbound TCP connection: optional SNI sniffing, rule matching,
    /// outbound dialing, live statistics registration, and cancellable bidirectional relay.
    pub async fn handle_tcp<S>(&self, mut inbound: S, metadata: Metadata) -> io::Result<()>
    where
        S: AsyncRead + AsyncWrite + Unpin + Send,
    {
        self.forward_inbound(metadata.inbound_type, async move {
            self.handle_tcp_inner(InboundStream::Dyn(&mut inbound), metadata)
                .await
        })
        .await
    }

    /// Handles an accepted raw [`TcpStream`], enabling zero-copy kernel `splice(2)` when
    /// relaying to a direct TCP outbound on Linux/Android.
    pub async fn handle_tcp_stream(
        &self,
        inbound: TcpStream,
        metadata: Metadata,
    ) -> io::Result<()> {
        self.forward_inbound(
            metadata.inbound_type,
            self.handle_tcp_inner(InboundStream::Tcp(inbound), metadata),
        )
        .await
    }

    async fn handle_tcp_inner(
        &self,
        inbound: InboundStream<'_>,
        metadata: Metadata,
    ) -> io::Result<()> {
        if metadata.inbound_type == InboundType::Vmess
            && metadata.network == Network::Tcp
            && metadata.dst_port == 80
            && let Some((host, key)) = self.enrollment_routes.get(&metadata.in_name)
            && metadata.host.eq_ignore_ascii_case(host)
        {
            return enrollment::serve(inbound, enrollment::Registry::shared(), *key).await;
        }
        #[cfg(not(feature = "embed"))]
        if !self.allows_inbound(metadata.inbound_type) {
            return Ok(());
        }
        if self.stats().traces().is_enabled() {
            let trace_id = uuid::Uuid::new_v4();
            if let Some(guard) = self.stats().traces().begin_flow(|| FlowMetadataInit {
                id: trace_id.to_string(),
                network: metadata.network.as_str().to_owned(),
                inbound_type: metadata.inbound_type.as_str().to_owned(),
                inbound_name: metadata.in_name.clone(),
                source: metadata
                    .src_ip
                    .map(|ip| SocketAddr::new(ip, metadata.src_port)),
                host: metadata.host.clone(),
                dst_ip: metadata.dst_ip,
                dst_port: metadata.dst_port,
            }) {
                let flow = guard.trace();
                return mahoro_common::conn_trace::scope(
                    flow,
                    self.handle_tcp_traced(inbound, metadata, Some(trace_id), Some(guard)),
                )
                .await;
            }
        }
        self.handle_tcp_traced(inbound, metadata, None, None).await
    }

    async fn handle_tcp_traced(
        &self,
        mut inbound: InboundStream<'_>,
        mut metadata: Metadata,
        trace_id: Option<uuid::Uuid>,
        trace_guard: Option<FlowTraceGuard>,
    ) -> io::Result<()> {
        Self::apply_dns_mapping(&self.resolver, &mut metadata);
        let missing_fakeip = metadata.host.is_empty()
            && metadata
                .dst_ip
                .is_some_and(|ip| self.resolver.is_fakeip(ip));
        #[cfg(feature = "mitm")]
        let (mut sniffed_prefix, sniffed) = if self.sniffer_enabled.load(Ordering::Acquire) {
            self.sniffer
                .sniff_tcp(&mut inbound, &mut metadata, self.geo.as_deref())
                .await
        } else {
            (None, false)
        };
        #[cfg(not(feature = "mitm"))]
        let (sniffed_prefix, sniffed) = if self.sniffer_enabled.load(Ordering::Acquire) {
            self.sniffer
                .sniff_tcp(&mut inbound, &mut metadata, self.geo.as_deref())
                .await
        } else {
            (None, false)
        };
        if missing_fakeip && !sniffed {
            if let Some(guard) = trace_guard {
                guard.record(TraceStage::FakeIp {
                    outcome: "missing",
                    host: None,
                    dns_mode: Some("fake-ip"),
                });
                guard.finish(
                    FlowStatus::Failed,
                    "fakeip_missing",
                    Some("fake DNS record missing"),
                    0,
                    0,
                );
            }
            return Err(io::Error::other("fake DNS record missing"));
        }

        #[cfg(feature = "mitm")]
        if !metadata.skip_mitm
            && let Some(runtime) = self.mitm_runtime()
            && runtime.should_intercept(
                metadata.src_ip,
                metadata.rule_host(),
                metadata.dst_ip,
                metadata.dst_port,
            )
        {
            return super::mitm::handle_tcp_mitm(
                runtime,
                inbound,
                metadata,
                sniffed_prefix.unwrap_or_default(),
                trace_guard,
            )
            .await;
        }

        #[cfg(feature = "mitm")]
        if !metadata.skip_mitm
            && let Some(http_rt) = self.http_engine_runtime()
            && http_rt.should_intercept(metadata.rule_host(), metadata.dst_ip, metadata.dst_port)
        {
            match super::mitm::peek_plaintext_http1(
                &mut inbound,
                sniffed_prefix.take().unwrap_or_default(),
            )
            .await
            {
                super::mitm::PlaintextPeek::Http1(prefix) => {
                    return super::mitm::handle_tcp_http_engine(
                        http_rt,
                        inbound,
                        metadata,
                        prefix,
                        trace_guard,
                    )
                    .await;
                }
                super::mitm::PlaintextPeek::Passthrough(prefix) => {
                    sniffed_prefix = (!prefix.is_empty()).then_some(prefix);
                }
            }
        }

        let mut prefix = sniffed_prefix;
        let (dial, matched, initial_upload) = {
            // Drive a single bounded read alongside routing and each dial. Only an
            // early handshake must wait for it; a normal dial cancels it on drop.
            let mut read = std::pin::pin!(inbound.first_payload());
            let matched =
                match prefetch_during(&mut read, &mut prefix, self.match_inbound(&mut metadata))
                    .await
                {
                    Ok(matched) => matched,
                    Err(error) => {
                        if let Some(guard) = trace_guard {
                            guard.finish(
                                FlowStatus::Failed,
                                "route_failed",
                                Some(&error.to_string()),
                                0,
                                0,
                            );
                        }
                        return Err(error);
                    }
                };
            let ctx = self.dial_context();
            let hosts_target = self.hosts_dial_target(&mut metadata);
            let mut initial_upload = 0;
            let mut retry = DialRetry::new();
            let mut attempt_num = 0u32;
            loop {
                attempt_num = attempt_num.saturating_add(1);
                let attempt_start = trace_guard.is_some().then(std::time::Instant::now);
                let establish = async {
                    let connect = matched
                        .adapter
                        .dial_tracked(hosts_target.as_ref().unwrap_or(&metadata), &ctx);
                    let mut dial = prefetch_during(&mut read, &mut prefix, connect).await?;
                    if dial.stream.as_ref().needs_handshake() {
                        let payload = match prefix.as_deref() {
                            Some(payload) => payload,
                            None => prefix.insert(read.as_mut().await).as_slice(),
                        };
                        if payload.is_empty() {
                            let _ = dial.stream.write(&[]).await?;
                        } else {
                            dial.stream.write_all(payload).await?;
                        }
                        dial.stream.flush().await?;
                        initial_upload = payload.len() as i64;
                        // Preserve the prefix across failed writes, but never replay
                        // bytes already accepted by the winning handshake.
                        prefix = None;
                    }
                    Ok(dial)
                };
                let attempt = retry
                    .attempt(establish, |error| {
                        self.log_dial_error(&matched, &metadata, error);
                        if let (Some(guard), Some(start)) = (trace_guard.as_ref(), attempt_start) {
                            let outcome = if error.kind() == io::ErrorKind::TimedOut {
                                "timeout"
                            } else {
                                "error"
                            };
                            guard.record(TraceStage::DialAttempt {
                                attempt: attempt_num,
                                adapter: matched.adapter.name().to_owned(),
                                network: "tcp",
                                outcome,
                                duration_us: start.elapsed().as_micros() as u64,
                                chain: Vec::new(),
                                remote_dst: None,
                                error: Some(error.to_string()),
                            });
                        }
                    })
                    .await;
                #[cfg(feature = "embed")]
                if let Err(error) = &attempt
                    && self.allows_inbound(metadata.inbound_type)
                {
                    self.stats().notify_dial_failure(&matched, &metadata, error);
                }
                match attempt {
                    Ok(Some(dial)) => {
                        if let (Some(guard), Some(start)) = (trace_guard.as_ref(), attempt_start) {
                            guard.record(TraceStage::DialAttempt {
                                attempt: attempt_num,
                                adapter: matched.adapter.name().to_owned(),
                                network: "tcp",
                                outcome: "ok",
                                duration_us: start.elapsed().as_micros() as u64,
                                chain: dial.chain.clone(),
                                remote_dst: dial
                                    .stream
                                    .as_ref()
                                    .remote_ip()
                                    .map(|ip| ip.to_string()),
                                error: None,
                            });
                        }
                        break (dial, matched, initial_upload);
                    }
                    Ok(None) => {}
                    Err(error) => {
                        if let Some(guard) = trace_guard {
                            guard.finish(
                                FlowStatus::Failed,
                                "dial_failed",
                                Some(&error.to_string()),
                                0,
                                0,
                            );
                        }
                        return Err(error);
                    }
                }
            }
        };
        let relay_prefix = prefix.unwrap_or_default();
        let mut outbound = dial.stream;
        if let Some(ip) = outbound.as_ref().remote_ip() {
            metadata.remote_dst = ip.to_string();
        }
        if let Some(guard) = trace_guard.as_ref() {
            guard.mark_tracker_attached(&dial.chain);
        }

        let tracker_params = NewTrackerParams {
            metadata,
            chains: dial.chain,
            provider_chains: dial.provider_chain,
            rule: matched.rule_name,
            rule_payload: matched.rule_payload,
            initial_upload,
            initial_download: 0,
            push_to_manager: true,
        };
        let tracker = match trace_id {
            Some(id) => self.stats().track_with_id(id, tracker_params),
            None => self.stats().track(tracker_params),
        };
        let _close_tracker = CloseTrackerOnDrop(&tracker);

        if outbound.as_ref().is_terminal() {
            // Closing the terminal outbound removes its tracker. Its independent
            // read side still delivers EOF to the client, after the REJECT-DROP delay.
            let (mut reader, mut writer) = tokio::io::split(inbound);
            tokio::join!(
                async {
                    if relay_prefix.is_empty() {
                        let mut buffer = PooledBuffer::new(RELAY_BUF_SIZE);
                        let _ = reader.read(&mut buffer).await;
                    }
                    tracker.close();
                },
                async {
                    let _ = outbound.read(&mut [0]).await;
                    let _ = writer.shutdown().await;
                },
            );
            if let Some(guard) = trace_guard {
                let (up, down) = tracker.transfer_totals();
                guard.finish(FlowStatus::Rejected, "rejected", None, up, down);
            }
            return Ok(());
        }

        let cancel = Arc::new(Notify::new());
        let cancel_hook = Arc::clone(&cancel);
        tracker.set_on_close(move || {
            cancel_hook.notify_one();
        });

        #[cfg(any(target_os = "linux", target_os = "android"))]
        if let (Some(in_tcp), Some(target)) =
            (inbound.as_tcp(), outbound.as_ref().tcp_splice_target())
        {
            use mahoro_outbound::adapter::TcpSpliceTarget;
            let (out_tcp, strip_header) = match target {
                TcpSpliceTarget::Raw(tcp) => (tcp, false),
                TcpSpliceTarget::VlessResponseHeader(tcp) => (tcp, true),
            };
            let trace_ref = trace_guard.as_ref().map(FlowTraceGuard::trace);
            let first_reply = std::sync::atomic::AtomicBool::new(false);
            let result = mahoro_net::splice::splice_bidirectional_with_download_prelude(
                in_tcp,
                out_tcp,
                &relay_prefix,
                async {
                    if strip_header {
                        mahoro_transport::vless::consume_tcp_response_header(out_tcp).await?;
                    }
                    Ok(())
                },
                |n| tracker.record_upload(n as i64),
                |n| {
                    tracker.record_download(n as i64);
                    if n > 0
                        && let Some(flow) = &trace_ref
                        && !first_reply.swap(true, Ordering::AcqRel)
                    {
                        flow.record_stage(TraceStage::FirstReply { bytes: n });
                    }
                },
                &cancel,
            )
            .await;
            if let Some(guard) = trace_guard {
                let (up, down) = tracker.transfer_totals();
                if tracker.is_closed() {
                    guard.finish(FlowStatus::Closed, "api_close", None, up, down);
                } else {
                    match &result {
                        Ok(()) => guard.finish(FlowStatus::Closed, "eof", None, up, down),
                        Err(error) => guard.finish(
                            FlowStatus::Failed,
                            "io_error",
                            Some(&error.to_string()),
                            up,
                            down,
                        ),
                    }
                }
            }
            return result;
        }

        let trace_ref = trace_guard.as_ref().map(FlowTraceGuard::trace);
        let result = relay_bidirectional(
            inbound,
            outbound,
            relay_prefix,
            &tracker,
            &cancel,
            trace_ref.as_ref(),
        )
        .await;
        if let Some(guard) = trace_guard {
            let (up, down) = tracker.transfer_totals();
            if tracker.is_closed() {
                guard.finish(FlowStatus::Closed, "api_close", None, up, down);
            } else {
                match &result {
                    Ok(()) => guard.finish(FlowStatus::Closed, "eof", None, up, down),
                    Err(error) => guard.finish(
                        FlowStatus::Failed,
                        "io_error",
                        Some(&error.to_string()),
                        up,
                        down,
                    ),
                }
            }
        }
        result
    }
}
