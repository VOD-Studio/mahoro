//! MITM, plaintext HTTP engine, capture, and script/module runtime integration on [`Tunnel`].

use std::io;
use std::net::SocketAddr;
use std::sync::Arc;

use mahoro_common::conn_trace::{FlowStatus, FlowTraceGuard, TraceStage};
use mahoro_common::constant::LogLevel;
use mahoro_common::metadata::Metadata;
#[cfg(feature = "mitm-script")]
use mahoro_rules::rule::parser::parse_rule_line;
#[cfg(feature = "mitm-script")]
use mahoro_rules::rule::{CompiledRuleTable, RuleWrapper};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

use crate::dial_retry::DialRetry;

use super::tcp::{FIRST_PAYLOAD_TIMEOUT, InboundStream};
use super::{MatchOutcome, Tunnel};

impl Tunnel {
    pub(crate) fn log_warning(&self, message: String) {
        mahoro_outbound::adapter::ProxyDialer::log(
            self.proxy_dialer.as_ref(),
            LogLevel::Warning,
            message,
        );
    }

    /// Attaches or clears the active pre-dial MITM Interception runtime on this tunnel.
    pub fn set_mitm_runtime(&self, runtime: Option<Arc<crate::mitm::MitmRuntime>>) {
        *self
            .mitm
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = runtime;
    }

    /// Returns a cloned handle to the active MITM Interception runtime, if enabled.
    #[must_use]
    pub fn mitm_runtime(&self) -> Option<Arc<crate::mitm::MitmRuntime>> {
        self.mitm
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }

    /// Attaches or clears the active plaintext HTTP Engine runtime (`http-engine:`) on this tunnel.
    pub fn set_http_engine_runtime(&self, runtime: Option<Arc<crate::mitm::HttpEngineRuntime>>) {
        *self
            .http_engine
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = runtime;
    }

    /// Returns a cloned handle to the active plaintext HTTP Engine runtime, if enabled.
    #[must_use]
    pub fn http_engine_runtime(&self) -> Option<Arc<crate::mitm::HttpEngineRuntime>> {
        self.http_engine
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }

    /// Attaches or clears the compiled M2 Map Local and Rewrite rules on this tunnel.
    pub fn set_mitm_rules(&self, rules: Option<Arc<crate::mitm::MitmRules>>) {
        *self
            .mitm_rules
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = rules;
    }

    /// Returns a cloned handle to the compiled M2 Map Local and Rewrite rules, if any.
    #[must_use]
    pub fn mitm_rules(&self) -> Option<Arc<crate::mitm::MitmRules>> {
        self.mitm_rules
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }

    /// Attaches or clears the active bounded traffic [`CaptureStore`] on this tunnel.
    pub fn set_capture_store(&self, store: Option<Arc<crate::mitm::CaptureStore>>) {
        *self
            .capture
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = store;
    }

    /// Returns a cloned handle to the active bounded traffic [`CaptureStore`], if enabled.
    #[must_use]
    pub fn capture_store(&self) -> Option<Arc<crate::mitm::CaptureStore>> {
        self.capture
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }

    /// Attaches or clears the active [`ScriptManager`] on this tunnel, shutting down any
    /// previously attached scheduler cleanly.
    #[cfg(feature = "mitm-script")]
    pub fn set_script_manager(&self, manager: Option<Arc<crate::script::ScriptManager>>) {
        let prev = std::mem::replace(
            &mut *self
                .script_manager
                .write()
                .unwrap_or_else(std::sync::PoisonError::into_inner),
            manager,
        );
        if let Some(old) = prev {
            old.shutdown();
        }
    }

    /// Returns a cloned handle to the active [`ScriptManager`], if configured.
    #[cfg(feature = "mitm-script")]
    #[must_use]
    pub fn script_manager(&self) -> Option<Arc<crate::script::ScriptManager>> {
        self.script_manager
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }

    /// Attaches or clears the active [`ModuleRegistry`] on this tunnel.
    #[cfg(feature = "mitm-script")]
    pub fn set_module_registry(&self, registry: Option<Arc<crate::script::ModuleRegistry>>) {
        *self
            .module_registry
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = registry;
    }

    /// Returns a cloned handle to the active [`ModuleRegistry`], if configured.
    #[cfg(feature = "mitm-script")]
    #[must_use]
    pub fn module_registry(&self) -> Option<Arc<crate::script::ModuleRegistry>> {
        self.module_registry
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }

    /// Replaces the previously installed module routing-rule prefix ahead of the base rule table.
    ///
    /// Passing an empty slice removes any previously installed module rules without touching
    /// native config rules, preventing accumulation or stale rules on module toggles/refreshes.
    #[cfg(feature = "mitm-script")]
    pub fn replace_module_rule_lines(&self, lines: &[String]) {
        let mut prefix_len = self
            .module_rules_prefix_len
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let mut next_rules = Vec::with_capacity(lines.len());
        for line in lines {
            if let Ok(rule) = parse_rule_line(line, None) {
                next_rules.push(Arc::new(RuleWrapper::new(rule)));
            }
        }
        let new_prefix_len = next_rules.len();
        if *prefix_len == 0 && new_prefix_len == 0 {
            return;
        }
        let existing = self
            .rules
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone();
        let all_existing = existing.rules();
        let strip = (*prefix_len).min(all_existing.len());
        next_rules.extend(all_existing[strip..].iter().cloned());
        let compiled = Arc::new(CompiledRuleTable::new(next_rules));
        if let Ok(mut guard) = self.rules.write() {
            *guard = compiled;
        }
        *prefix_len = new_prefix_len;
    }

    /// Replaces the dynamic module host override overlay on the live [`DnsResolver`].
    ///
    /// Passing an empty map clears any previously installed module host mappings.
    #[cfg(feature = "mitm-script")]
    pub fn replace_module_hosts(&self, hosts: &std::collections::BTreeMap<String, String>) {
        let entries = hosts.iter().filter_map(|(pattern, raw_val)| {
            let values: Vec<mahoro_dns::hosts::HostValue> = raw_val
                .split(',')
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(mahoro_dns::hosts::HostValue::parse)
                .collect();
            (!values.is_empty()).then(|| (pattern.clone(), values))
        });
        self.resolver.set_module_hosts(entries);
    }

    /// Routes and dials an upstream TCP connection with `skip_mitm = true`, optionally
    /// targeting a specific named outbound adapter/group instead of normal rule matching.
    pub(crate) async fn dial_mitm_upstream_via(
        &self,
        mut metadata: Metadata,
        proxy_override: Option<&str>,
    ) -> io::Result<mahoro_outbound::adapter::BoxedStream> {
        metadata.skip_mitm = true;
        if !self.allows_inbound(metadata.inbound_type) {
            return Err(io::Error::new(
                io::ErrorKind::ConnectionAborted,
                "tunnel forwarding is paused",
            ));
        }
        Self::apply_dns_mapping(&self.resolver, &mut metadata);
        let missing_fakeip = metadata.host.is_empty()
            && metadata
                .dst_ip
                .is_some_and(|ip| self.resolver.is_fakeip(ip));
        if missing_fakeip {
            return Err(io::Error::other("fake DNS record missing"));
        }
        let matched = if let Some(name) = proxy_override.map(str::trim).filter(|s| !s.is_empty()) {
            let adapter = self.proxies_snapshot().get(name).cloned().ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::NotFound,
                    format!("unknown proxy adapter: {name}"),
                )
            })?;
            MatchOutcome {
                adapter,
                rule_name: "ReplayProxy".to_owned(),
                rule_payload: name.to_owned(),
            }
        } else {
            self.match_inbound(&mut metadata).await?
        };
        let ctx = self.dial_context();
        let hosts_target = self.hosts_dial_target(&mut metadata);
        let mut retry = DialRetry::new();
        let mut attempt_num = 0u32;
        let dial = loop {
            attempt_num = attempt_num.saturating_add(1);
            let attempt_start =
                mahoro_common::conn_trace::is_active().then(std::time::Instant::now);
            let target = hosts_target.as_ref().unwrap_or(&metadata);
            let establish = matched.adapter.dial_tracked(target, &ctx);
            if let Some(dial) = retry
                .attempt(establish, |error| {
                    self.log_warning(format!(
                        "[MITM] dial {} ({}) failed: {error}",
                        matched.adapter.name(),
                        metadata.remote_address()
                    ));
                    if let Some(start) = attempt_start {
                        let outcome = if error.kind() == io::ErrorKind::TimedOut {
                            "timeout"
                        } else {
                            "error"
                        };
                        mahoro_common::conn_trace::record_with(|| TraceStage::DialAttempt {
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
                .await?
            {
                if let Some(start) = attempt_start {
                    let chain = dial.chain.clone();
                    let remote_dst = dial.stream.as_ref().remote_ip().map(|ip| ip.to_string());
                    mahoro_common::conn_trace::record_with(|| TraceStage::DialAttempt {
                        attempt: attempt_num,
                        adapter: matched.adapter.name().to_owned(),
                        network: "tcp",
                        outcome: "ok",
                        duration_us: start.elapsed().as_micros() as u64,
                        chain,
                        remote_dst,
                        error: None,
                    });
                }
                break dial;
            }
        };
        if dial.stream.as_ref().is_terminal() {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!("connection rejected by {}", matched.adapter.name()),
            ));
        }
        Ok(self.stats().track_stream(dial, metadata, Some(matched)))
    }
}

pub(super) async fn handle_tcp_mitm(
    runtime: Arc<crate::mitm::MitmRuntime>,
    inbound: InboundStream<'_>,
    metadata: Metadata,
    prefix: Vec<u8>,
    trace_guard: Option<FlowTraceGuard>,
) -> io::Result<()> {
    let target_host = if !metadata.host.is_empty() {
        metadata.host.clone()
    } else {
        metadata.sniff_host.clone()
    };
    let sni = (!metadata.sniff_host.is_empty()).then(|| metadata.sniff_host.clone());
    let connection_id = runtime.engine.next_connection_id();
    let _trace_reg = trace_guard
        .as_ref()
        .map(|guard| runtime.register_trace(connection_id, guard.trace()));
    let routing_context = Some(mahoro_mitm::upstream::RoutingContext::new(
        crate::mitm::MitmRoutingContext {
            metadata: metadata.clone(),
            trace: trace_guard.as_ref().map(FlowTraceGuard::trace),
        },
    ));
    let ctx = mahoro_mitm::http_engine::ConnectionContext {
        connection_id,
        client_addr: metadata
            .src_ip
            .map(|ip| SocketAddr::new(ip, metadata.src_port)),
        target_host,
        dst_ip: metadata.dst_ip,
        target_port: metadata.dst_port,
        is_tls: true,
        sni,
        routing_context,
    };
    let result = match inbound {
        InboundStream::Tcp(tcp) => {
            if prefix.is_empty() {
                runtime.engine.handle_tls(tcp, ctx).await
            } else {
                runtime
                    .engine
                    .handle_tls(mahoro_mitm::engine::PrefixedStream::new(prefix, tcp), ctx)
                    .await
            }
        }
        InboundStream::Dyn(stream) => {
            // `MitmEngine::handle_tls` requires a `'static` stream while `Tunnel::handle_tcp`
            // accepts borrowed streams. Bridge via a duplex pipe and drain outbound bytes/alerts
            // before cancelling the inbound pump.
            let (mitm_io, bridge_io) = tokio::io::duplex(64 * 1024);
            let (mut in_read, mut in_write) = tokio::io::split(stream);
            let (mut br_read, mut br_write) = tokio::io::split(bridge_io);
            let mitm_and_drain = async {
                let (res, ()) = tokio::join!(
                    async move {
                        if prefix.is_empty() {
                            runtime.engine.handle_tls(mitm_io, ctx).await
                        } else {
                            runtime
                                .engine
                                .handle_tls(
                                    mahoro_mitm::engine::PrefixedStream::new(prefix, mitm_io),
                                    ctx,
                                )
                                .await
                        }
                    },
                    async {
                        let _ = tokio::io::copy(&mut br_read, &mut in_write).await;
                        let _ = in_write.shutdown().await;
                    },
                );
                res
            };
            tokio::select! {
                res = mitm_and_drain => res,
                () = async {
                    let _ = tokio::io::copy(&mut in_read, &mut br_write).await;
                    let _ = br_write.shutdown().await;
                    std::future::pending::<()>().await;
                } => unreachable!(),
            }
        }
    };
    let result = result.map_err(io::Error::other);
    if let Some(guard) = trace_guard {
        match &result {
            Ok(()) => guard.finish(FlowStatus::Closed, "eof", None, 0, 0),
            Err(error) => guard.finish(
                FlowStatus::Failed,
                "mitm_error",
                Some(&error.to_string()),
                0,
                0,
            ),
        }
    }
    result
}

pub(super) enum PlaintextPeek {
    Http1(Vec<u8>),
    Passthrough(Vec<u8>),
}

pub(super) async fn peek_plaintext_http1(
    inbound: &mut InboundStream<'_>,
    mut prefix: Vec<u8>,
) -> PlaintextPeek {
    use mahoro_mitm::engine::{
        Http1PrefixMatch, MAX_HTTP1_METHOD_PREFIX_LEN, classify_http1_prefix,
    };

    let mut scratch = [0u8; 64];
    loop {
        match classify_http1_prefix(&prefix) {
            Http1PrefixMatch::Match => return PlaintextPeek::Http1(prefix),
            Http1PrefixMatch::NotHttp1 => return PlaintextPeek::Passthrough(prefix),
            Http1PrefixMatch::NeedMore => {
                if prefix.len() >= MAX_HTTP1_METHOD_PREFIX_LEN {
                    return PlaintextPeek::Passthrough(prefix);
                }
                match tokio::time::timeout(FIRST_PAYLOAD_TIMEOUT, inbound.read(&mut scratch)).await
                {
                    Ok(Ok(0)) | Ok(Err(_)) | Err(_) => return PlaintextPeek::Passthrough(prefix),
                    Ok(Ok(n)) => prefix.extend_from_slice(&scratch[..n]),
                }
            }
        }
    }
}

pub(super) async fn handle_tcp_http_engine(
    runtime: Arc<crate::mitm::HttpEngineRuntime>,
    inbound: InboundStream<'_>,
    metadata: Metadata,
    prefix: Vec<u8>,
    trace_guard: Option<FlowTraceGuard>,
) -> io::Result<()> {
    let target_host = if !metadata.host.is_empty() {
        metadata.host.clone()
    } else {
        metadata.sniff_host.clone()
    };
    let connection_id = runtime.next_connection_id();
    let _trace_reg = trace_guard.as_ref().map(|guard| {
        guard.record(TraceStage::MitmIntercept {
            mode: "http_engine",
            alpn: Some("http/1.1".to_owned()),
            handshake_ok: None,
            pinning_alert: None,
            error: None,
        });
        runtime.register_trace(connection_id, guard.trace())
    });
    let routing_context = Some(mahoro_mitm::upstream::RoutingContext::new(
        crate::mitm::MitmRoutingContext {
            metadata: metadata.clone(),
            trace: trace_guard.as_ref().map(FlowTraceGuard::trace),
        },
    ));
    let ctx = mahoro_mitm::http_engine::ConnectionContext {
        connection_id,
        client_addr: metadata
            .src_ip
            .map(|ip| SocketAddr::new(ip, metadata.src_port)),
        target_host,
        dst_ip: metadata.dst_ip,
        target_port: metadata.dst_port,
        is_tls: false,
        sni: None,
        routing_context,
    };
    let result = match inbound {
        InboundStream::Tcp(tcp) => {
            if prefix.is_empty() {
                runtime.http_engine.serve_http1(tcp, ctx).await
            } else {
                runtime
                    .http_engine
                    .serve_http1(mahoro_mitm::engine::PrefixedStream::new(prefix, tcp), ctx)
                    .await
            }
        }
        InboundStream::Dyn(stream) => {
            let (http_io, bridge_io) = tokio::io::duplex(64 * 1024);
            let (mut in_read, mut in_write) = tokio::io::split(stream);
            let (mut br_read, mut br_write) = tokio::io::split(bridge_io);
            let serve_and_drain = async {
                let (res, ()) = tokio::join!(
                    async move {
                        if prefix.is_empty() {
                            runtime.http_engine.serve_http1(http_io, ctx).await
                        } else {
                            runtime
                                .http_engine
                                .serve_http1(
                                    mahoro_mitm::engine::PrefixedStream::new(prefix, http_io),
                                    ctx,
                                )
                                .await
                        }
                    },
                    async {
                        let _ = tokio::io::copy(&mut br_read, &mut in_write).await;
                        let _ = in_write.shutdown().await;
                    },
                );
                res
            };
            tokio::select! {
                res = serve_and_drain => res,
                () = async {
                    let _ = tokio::io::copy(&mut in_read, &mut br_write).await;
                    let _ = br_write.shutdown().await;
                    std::future::pending::<()>().await;
                } => unreachable!(),
            }
        }
    };
    let result = result.map_err(io::Error::other);
    if let Some(guard) = trace_guard {
        match &result {
            Ok(()) => guard.finish(FlowStatus::Closed, "eof", None, 0, 0),
            Err(error) => guard.finish(
                FlowStatus::Failed,
                "mitm_error",
                Some(&error.to_string()),
                0,
                0,
            ),
        }
    }
    result
}
