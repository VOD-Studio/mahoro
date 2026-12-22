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
        if let Some(watchdog) = self.watchdog() {
            watchdog.reapply();
        }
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
    /// using a preselected route instead of normal rule matching.
    pub(crate) async fn dial_mitm_upstream_via(
        &self,
        mut metadata: Metadata,
        proxy_override: Option<MatchOutcome>,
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
        let matched = match proxy_override {
            Some(matched) => matched,
            None => self.match_inbound(&mut metadata).await?,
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

pub(super) enum Interception {
    Tls(Arc<crate::mitm::MitmRuntime>),
    Http(Arc<crate::mitm::HttpEngineRuntime>),
}

impl Interception {
    pub(super) async fn serve(
        self,
        inbound: InboundStream<'_>,
        metadata: &mut Metadata,
        prefix: Vec<u8>,
        trace_guard: Option<FlowTraceGuard>,
    ) -> io::Result<()> {
        use mahoro_mitm::engine::PrefixedStream;
        use tokio_util::either::Either;

        let (connection_id, _registration) = match &self {
            Self::Tls(runtime) => {
                let id = runtime.engine.next_connection_id();
                let registration = trace_guard
                    .as_ref()
                    .map(|guard| runtime.register_trace(id, guard.trace()));
                (id, registration)
            }
            Self::Http(runtime) => {
                let id = runtime.next_connection_id();
                let registration = trace_guard.as_ref().map(|guard| {
                    guard.record(TraceStage::MitmIntercept {
                        mode: "http_engine",
                        alpn: Some("http/1.1".to_owned()),
                        handshake_ok: None,
                        pinning_alert: None,
                        error: None,
                    });
                    runtime.register_trace(id, guard.trace())
                });
                (id, registration)
            }
        };
        let is_tls = matches!(self, Self::Tls(_));
        let ctx = mahoro_mitm::http_engine::ConnectionContext {
            connection_id,
            client_addr: metadata
                .src_ip
                .map(|ip| SocketAddr::new(ip, metadata.src_port)),
            target_host: if metadata.host.is_empty() {
                metadata.sniff_host.clone()
            } else {
                metadata.host.clone()
            },
            dst_ip: metadata.dst_ip,
            target_port: metadata.dst_port,
            is_tls,
            sni: (is_tls && !metadata.sniff_host.is_empty()).then(|| metadata.sniff_host.clone()),
            routing_context: Some(mahoro_mitm::upstream::RoutingContext::new(
                crate::mitm::MitmRoutingContext {
                    metadata: std::mem::take(metadata),
                    trace: trace_guard.as_ref().map(FlowTraceGuard::trace),
                },
            )),
        };

        // Use one concrete stream type for all four combinations of socket,
        // bridge and replay prefix, without boxing I/O or losing vectored writes.
        let serve = |stream| {
            let io = if prefix.is_empty() {
                Either::Left(stream)
            } else {
                Either::Right(PrefixedStream::new(prefix, stream))
            };
            match &self {
                // Only intercepted TLS connections need a handshake and raw
                // fallback state machine. Don't size every TCP task for it.
                Self::Tls(runtime) => Either::Left(Box::pin(runtime.engine.handle_tls(io, ctx))),
                Self::Http(runtime) => Either::Right(runtime.http_engine.serve_http1(io, ctx)),
            }
        };
        let result = match inbound {
            InboundStream::Tcp(tcp) => serve(Either::Left(tcp)).await,
            InboundStream::Dyn(stream) => {
                // The engines need 'static I/O. Drain replies and TLS alerts
                // before cancelling the pump from a borrowed stream.
                let (engine_io, bridge_io) = tokio::io::duplex(64 * 1024);
                let (mut in_read, mut in_write) = tokio::io::split(stream);
                let (mut br_read, mut br_write) = tokio::io::split(bridge_io);
                let serve_and_drain = async {
                    let (res, ()) = tokio::join!(serve(Either::Right(engine_io)), async {
                        let _ = tokio::io::copy(&mut br_read, &mut in_write).await;
                        let _ = in_write.shutdown().await;
                    });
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
                    if is_tls { "mitm_error" } else { "io_error" },
                    Some(&error.to_string()),
                    0,
                    0,
                ),
            }
        }
        result
    }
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
