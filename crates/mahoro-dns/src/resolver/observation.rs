use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime};

use hickory_proto::op::{Message, Query};
use mahoro_common::observer::{ObserverSlot, Registration};

use super::{DnsError, DnsResolver, NameServer, NameServerProtocol, QueryInitiator};
use crate::wire_cache::AnswerSource;

tokio::task_local! {
    pub(super) static INITIATOR: QueryInitiator;
}

/// 每个逻辑问题只交付一次，消息只在回调期间有效。没有胜出的上游时 upstream 为 None。
#[derive(Debug)]
pub struct QueryRecord<'a> {
    pub question: &'a Query,
    pub message: Option<&'a Message>,
    pub initiator: QueryInitiator,
    pub upstream: Option<&'a str>,
    pub cached: bool,
    pub start: SystemTime,
    pub elapsed: Duration,
    pub error: Option<&'static str>,
}

pub type QueryObserver = dyn Fn(QueryRecord<'_>) + Send + Sync;

impl DnsResolver {
    /// 直连、代理和引导解析器共享同一注册。回调同步执行，不得阻塞或在回调中替换自身。
    /// 返回后，旧观察者的回调已退出；在途请求不会交给新观察者。
    pub fn set_query_observer(&self, observer: Option<Arc<QueryObserver>>) {
        self.bootstrap.observer.set(observer);
    }

    /// 只控制合成 AAAA，不改变真实 IPv6 解析、已有租约或地址反查。
    pub fn set_fake_ipv6_enabled(&self, enabled: bool) {
        self.bootstrap
            .fake_ipv6
            .store(enabled, std::sync::atomic::Ordering::Relaxed);
    }
}

pub(super) struct QueryTrace {
    observer: Arc<Registration<QueryObserver>>,
    initiator: QueryInitiator,
    start: SystemTime,
    timer: Instant,
    upstream: Option<String>,
}

impl QueryTrace {
    pub(super) fn begin(
        slot: &ObserverSlot<QueryObserver>,
        initiator: impl FnOnce() -> QueryInitiator,
    ) -> Option<Self> {
        Some(Self {
            observer: slot.snapshot()?,
            initiator: initiator(),
            start: SystemTime::now(),
            timer: Instant::now(),
            upstream: None,
        })
    }

    pub(super) fn answered(
        &mut self,
        source: AnswerSource,
        primary: &[NameServer],
        fallback: &[NameServer],
    ) {
        self.upstream = match source {
            AnswerSource::Primary(index) => primary.get(index).map(endpoint),
            AnswerSource::Fallback(index) => fallback.get(index).map(endpoint),
            AnswerSource::System(addr) => Some(format!("system://{addr}")),
            AnswerSource::Dhcp(addr) => Some(format!("dhcp://{addr}")),
        };
    }

    pub(super) fn finish(
        self,
        request: &Message,
        result: Result<&Message, &DnsError>,
        cached: bool,
    ) {
        let Some(question) = request.queries.first() else {
            return;
        };
        self.observer.notify(|observer| {
            observer(QueryRecord {
                question,
                message: result.ok(),
                initiator: self.initiator,
                upstream: self.upstream.as_deref(),
                cached,
                start: self.start,
                elapsed: self.timer.elapsed(),
                error: result.err().map(query_error),
            })
        });
    }
}

// 不输出 URL 的用户信息、路径、参数、路由标签或包含上游原文的错误。
fn endpoint(server: &NameServer) -> String {
    use NameServerProtocol as Protocol;
    let scheme = match server.protocol {
        Protocol::Udp => "udp",
        Protocol::Tcp => "tcp",
        Protocol::Tls => "tls",
        Protocol::Http => "http",
        Protocol::Https => "https",
        Protocol::Quic => "quic",
        Protocol::Http3 => "h3",
        Protocol::Rcode(_) => return format!("rcode://{}", server.host),
        Protocol::System => return "system://".into(),
        Protocol::Dhcp => return "dhcp://".into(),
        Protocol::EasyTier => return "easytier://".into(),
        Protocol::Tailscale => return "tailscale://".into(),
    };
    if server.host.contains(':') {
        format!("{scheme}://[{}]:{}", server.host, server.port)
    } else {
        format!("{scheme}://{}:{}", server.host, server.port)
    }
}

fn query_error(error: &DnsError) -> &'static str {
    match error {
        DnsError::Shared(error) => query_error(error),
        DnsError::AllUpstreamsFailed(Some(error)) => query_error(error),
        DnsError::UpstreamFailure(code) => code,
        DnsError::Io(error) if error.kind() == std::io::ErrorKind::TimedOut => "timeout",
        DnsError::ResolveFailed(reason) if reason == "context deadline exceeded" => "timeout",
        DnsError::Io(_) => "DNS I/O error",
        DnsError::Proto(_) => "DNS protocol error",
        DnsError::InvalidDomain(_) => "invalid domain",
        DnsError::InvalidNameServer(_) | DnsError::NameServerUrl(_) => "invalid nameserver",
        DnsError::ProxyDnsFailed(_) => "proxy DNS failed",
        DnsError::NoNameServers | DnsError::AllUpstreamsFailed(None) => "no DNS servers",
        DnsError::Ipv6Disabled => "IPv6 disabled",
        DnsError::IpVersionMismatch => "IP version mismatch",
        _ => "DNS resolution failed",
    }
}
