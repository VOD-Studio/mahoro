//! Core outbound proxy adapter trait, metadata JSON schemas, and delay history tracking.
//!
//! Ported from `reference/mihomo/adapter/adapter.go` and `constant/adapters.go`.

use std::collections::VecDeque;
use std::future::Future;
use std::io;
use std::pin::Pin;
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant};

use chrono::{DateTime, Utc};
use mahoro_common::metadata::{Metadata, Network};
use mahoro_dns::resolver::DnsResolver;
use mahoro_net::dialer::Dialer;
use serde::Serialize;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

/// Maximum delay history entries retained per proxy (matches mihomo's `maxHistory = 10`).
pub const MAX_DELAY_HISTORY: usize = 10;

/// Type-erased async bidirectional byte stream returned by outbound adapters.
pub trait AsyncStream: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> AsyncStream for T {}

/// Boxed [`AsyncStream`] returned by [`ProxyAdapter::dial_tcp`].
pub type BoxedStream = Box<dyn AsyncStream>;

/// Boxed `Send` future alias used by dyn-compatible [`ProxyAdapter`] methods.
pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// Proxy adapter type enum matching mihomo's `/proxies` JSON `"type"` strings.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProxyType {
    Direct,
    Reject,
    RejectDrop,
    Compatible,
    Pass,
    Dns,
    Shadowsocks,
    Socks5,
    Http,
    Vmess,
    Vless,
    Trojan,
    Selector,
    Fallback,
    UrlTest,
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
            Self::Dns => "Dns",
            Self::Shadowsocks => "Shadowsocks",
            Self::Socks5 => "Socks5",
            Self::Http => "Http",
            Self::Vmess => "Vmess",
            Self::Vless => "Vless",
            Self::Trojan => "Trojan",
            Self::Selector => "Selector",
            Self::Fallback => "Fallback",
            Self::UrlTest => "URLTest",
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
    pub time: DateTime<Utc>,
    pub delay: u16,
}

/// Thread-safe ring buffer of recent delay measurements and liveness flag.
#[derive(Debug, Default)]
pub struct DelayStore {
    history: RwLock<VecDeque<DelayHistory>>,
}

impl DelayStore {
    /// Creates an empty [`DelayStore`].
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Appends a delay measurement (`0` means unreachable / failed).
    pub fn push(&self, delay_ms: u16) {
        if let Ok(mut guard) = self.history.write() {
            if guard.len() >= MAX_DELAY_HISTORY {
                guard.pop_front();
            }
            guard.push_back(DelayHistory {
                time: Utc::now(),
                delay: delay_ms,
            });
        }
    }

    /// Returns a snapshot of the recorded history.
    #[must_use]
    pub fn history(&self) -> Vec<DelayHistory> {
        self.history
            .read()
            .map(|g| g.iter().cloned().collect())
            .unwrap_or_default()
    }

    /// Returns the most recent measured delay in milliseconds (`0` if never tested or last failed).
    #[must_use]
    pub fn last_delay(&self) -> u16 {
        self.history
            .read()
            .ok()
            .and_then(|g| g.back().map(|h| h.delay))
            .unwrap_or(0)
    }

    /// Returns `true` if the proxy has never failed or its last check succeeded (`delay > 0`).
    #[must_use]
    pub fn alive(&self) -> bool {
        self.history
            .read()
            .ok()
            .and_then(|g| g.back().map(|h| h.delay > 0))
            .unwrap_or(true)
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

/// Shared runtime services passed into outbound adapters when dialing.
#[derive(Clone)]
pub struct DialContext {
    pub dialer: Arc<Dialer>,
    pub resolver: Arc<DnsResolver>,
}

impl DialContext {
    /// Creates a new [`DialContext`].
    #[must_use]
    pub fn new(dialer: Arc<Dialer>, resolver: Arc<DnsResolver>) -> Self {
        Self { dialer, resolver }
    }
}

/// Unified async outbound proxy interface mirroring mihomo's `constant.ProxyAdapter`.
pub trait ProxyAdapter: Send + Sync {
    /// Unique proxy or group name.
    fn name(&self) -> &str;

    /// Protocol or group type.
    fn proxy_type(&self) -> ProxyType;

    /// Whether this adapter supports UDP relay.
    fn support_udp(&self) -> bool;

    /// Dials an outbound TCP stream to `metadata`'s destination.
    fn dial_tcp<'a>(
        &'a self,
        metadata: &'a Metadata,
        ctx: &'a DialContext,
    ) -> BoxFuture<'a, io::Result<BoxedStream>>;

    /// Resolves the ordered proxy chain (leaf proxy first, outer group last) for `metadata`.
    fn chain(&self, _metadata: &Metadata) -> Vec<String> {
        vec![self.name().to_string()]
    }

    /// Records a latency measurement (`0` indicates failure).
    fn record_delay(&self, delay_ms: u16);

    /// Returns recent latency measurements.
    fn delay_history(&self) -> Vec<DelayHistory>;

    /// Returns whether the proxy is considered alive.
    fn alive(&self) -> bool {
        true
    }

    /// Returns the currently selected member name if this adapter is a proxy group.
    fn now(&self) -> Option<String> {
        None
    }

    /// Returns all member names if this adapter is a proxy group.
    fn all(&self) -> Option<Vec<String>> {
        None
    }

    /// Selects a member by name (only supported by `Selector` groups).
    fn select(&self, _name: &str) -> Result<(), String> {
        Err(format!(
            "proxy `{}` ({}) does not support manual selection",
            self.name(),
            self.proxy_type().as_str()
        ))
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
    let (use_tls, host, port, path) = parse_http_url(url)?;
    let meta = Metadata {
        network: Network::Tcp,
        host: host.clone(),
        dst_port: port,
        ..Default::default()
    };

    let start = Instant::now();
    let res = tokio::time::timeout(timeout, async move {
        let stream = adapter.dial_tcp(&meta, ctx).await?;
        let req = format!(
            "HEAD {path} HTTP/1.1\r\n\
             Host: {host}\r\n\
             User-Agent: clash-verge/mahoro\r\n\
             Connection: close\r\n\r\n"
        );
        if use_tls {
            let tls = mahoro_tls::client::TlsClient::new(
                &mahoro_tls::client::TlsClientOptions::default(),
            )
            .map_err(|e| io::Error::other(e.to_string()))?;
            let mut s = tls
                .connect(stream, &host)
                .await
                .map_err(|e| io::Error::other(e.to_string()))?;
            s.write_all(req.as_bytes()).await?;
            s.flush().await?;
            let mut buf = [0u8; 64];
            let n = s.read(&mut buf).await?;
            if n == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "empty HTTP delay-test response",
                ));
            }
        } else {
            let mut s = stream;
            s.write_all(req.as_bytes()).await?;
            s.flush().await?;
            let mut buf = [0u8; 64];
            let n = s.read(&mut buf).await?;
            if n == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "empty HTTP delay-test response",
                ));
            }
        }
        Ok::<(), io::Error>(())
    })
    .await;

    match res {
        Ok(Ok(())) => {
            let ms = start.elapsed().as_millis().clamp(1, u128::from(u16::MAX)) as u16;
            adapter.record_delay(ms);
            Ok(ms)
        }
        Ok(Err(e)) => {
            adapter.record_delay(0);
            Err(e)
        }
        Err(_) => {
            adapter.record_delay(0);
            Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "URL test timed out",
            ))
        }
    }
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
