//! HTTP proxy inbound listener supporting both `CONNECT` tunneling and plain HTTP forwarding,
//! with optional `Proxy-Authorization: Basic` verification.
//!
//! Ported from `reference/mihomo/listener/http/`.

use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_STD;
use mahoro_common::metadata::{InboundType, Metadata, Network};
use mahoro_core::tunnel::Tunnel;
use mahoro_net::auth::AuthStore;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpListener;

use crate::PrefixedStream;

/// Inbound name and optional routing overrides for an HTTP listener.
#[derive(Clone, Copy, Default)]
pub struct HttpRoute<'a> {
    pub name: &'a str,
    pub rule: &'a str,
    pub proxy: &'a str,
}

/// Handles a single accepted HTTP proxy connection (used by both `HttpListener` and `MixedListener`).
pub async fn handle_http_conn<IO>(
    stream: IO,
    peer_addr: SocketAddr,
    local_addr: SocketAddr,
    inbound_name: &str,
    auth: Option<&AuthStore>,
    tunnel: Arc<Tunnel>,
) -> io::Result<()>
where
    IO: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let route = HttpRoute {
        name: inbound_name,
        ..Default::default()
    };
    handle_http_route(stream, peer_addr, local_addr, route, auth, tunnel).await
}

/// Handles an HTTP proxy connection with the named listener's routing overrides.
pub async fn handle_http_route<IO>(
    mut stream: IO,
    peer_addr: SocketAddr,
    local_addr: SocketAddr,
    route: HttpRoute<'_>,
    auth: Option<&AuthStore>,
    tunnel: Arc<Tunnel>,
) -> io::Result<()>
where
    IO: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let Some((header_buf, user)) = authenticate_http_head(&mut stream, auth).await? else {
        return Ok(());
    };

    let head_str = String::from_utf8_lossy(&header_buf);
    let mut lines = head_str.split("\r\n");
    let request_line = lines.next().unwrap_or("");
    let mut parts = request_line.split_whitespace();
    let method = parts.next().unwrap_or("");
    let target_uri = parts.next().unwrap_or("");
    let version = parts.next().unwrap_or("HTTP/1.1");

    let mut host_header: Option<&str> = None;
    let mut forward_headers: Vec<&str> = Vec::new();
    for line in lines {
        if line.is_empty() {
            continue;
        }
        if let Some((k, v)) = line.split_once(':') {
            if k.eq_ignore_ascii_case("proxy-authorization") {
                continue;
            }
            if k.eq_ignore_ascii_case("proxy-connection") {
                continue;
            }
            if k.eq_ignore_ascii_case("host") {
                host_header = Some(v.trim());
            }
            forward_headers.push(line);
        }
    }

    if method.eq_ignore_ascii_case("CONNECT") {
        let (host, port) = parse_authority(target_uri, 443)?;
        let response = format!("{version} 200 Connection established\r\n\r\n");
        stream.write_all(response.as_bytes()).await?;
        stream.flush().await?;

        let mut meta = build_metadata(host, port, peer_addr, local_addr, route, user);
        meta.inbound_type = InboundType::Https;
        tunnel.handle_tcp(stream, meta).await
    } else {
        // Plain HTTP proxy request: extract host/port and rewrite absolute URI to origin-form path
        let (host, port, origin_path) = parse_http_request_target(target_uri, host_header)?;
        let mut rewritten = format!("{method} {origin_path} {version}\r\n");
        if host_header.is_none() {
            rewritten.push_str(&format!("Host: {host}:{port}\r\n"));
        }
        for hdr in forward_headers {
            rewritten.push_str(hdr);
            rewritten.push_str("\r\n");
        }
        rewritten.push_str("\r\n");

        let meta = build_metadata(host, port, peer_addr, local_addr, route, user);
        let prefixed = PrefixedStream::new(rewritten.into_bytes(), stream);
        tunnel.handle_tcp(prefixed, meta).await
    }
}

async fn read_http_head(
    stream: &mut (impl AsyncRead + AsyncWrite + Unpin),
) -> io::Result<Option<Vec<u8>>> {
    let mut head = Vec::with_capacity(1024);
    let mut byte = [0u8; 1];
    while head.len() < 16 * 1024 {
        if stream.read(&mut byte).await? == 0 {
            return Ok(None);
        }
        head.push(byte[0]);
        if head.ends_with(b"\r\n\r\n") {
            return Ok(Some(head));
        }
    }
    stream
        .write_all(b"HTTP/1.1 400 Bad Request\r\nConnection: close\r\n\r\n")
        .await?;
    Ok(None)
}

async fn authenticate_http_head(
    stream: &mut (impl AsyncRead + AsyncWrite + Unpin),
    auth: Option<&AuthStore>,
) -> io::Result<Option<(Vec<u8>, String)>> {
    let auth = auth.filter(|store| !store.is_empty());
    while let Some(head) = read_http_head(stream).await? {
        let text = String::from_utf8_lossy(&head);
        let mut lines = text.split("\r\n");
        let version = lines
            .next()
            .and_then(|line| line.split_whitespace().nth(2))
            .unwrap_or("HTTP/1.1");
        let header = |name: &str| {
            lines
                .clone()
                .filter_map(|line| line.split_once(':'))
                .find_map(|(key, value)| key.eq_ignore_ascii_case(name).then_some(value.trim()))
        };
        let encoded = header("proxy-authorization").and_then(basic_credentials);
        let credentials = encoded.and_then(decode_basic_credentials);
        if auth.is_none_or(|store| {
            credentials
                .as_ref()
                .is_some_and(|(user, password)| store.verify(user, password))
        }) {
            return Ok(Some((
                head,
                credentials.map(|(user, _)| user).unwrap_or_default(),
            )));
        }

        let challenge = encoded.is_none_or(str::is_empty);
        let status = if challenge {
            "407 Proxy Authentication Required"
        } else {
            "403 Forbidden"
        };
        let keep_alive = header("proxy-connection")
            .is_some_and(|value| value.eq_ignore_ascii_case("keep-alive"));
        let mut response = format!("{version} {status}\r\n");
        if keep_alive {
            response.push_str("Connection: keep-alive\r\nKeep-Alive: timeout=4\r\n");
        } else {
            response.push_str("Connection: close\r\n");
        }
        if challenge {
            response.push_str("Proxy-Authenticate: Basic\r\n");
        }
        if keep_alive {
            response.push_str("Proxy-Connection: keep-alive\r\n");
        }
        response.push_str("Content-Length: 0\r\n\r\n");
        stream.write_all(response.as_bytes()).await?;
        if !keep_alive {
            return Ok(None);
        }
    }
    Ok(None)
}

fn build_metadata(
    host: String,
    port: u16,
    peer_addr: SocketAddr,
    local_addr: SocketAddr,
    route: HttpRoute<'_>,
    user: String,
) -> Metadata {
    let (dst_ip, dst_host) = match host.parse::<IpAddr>() {
        Ok(ip) => (Some(ip), String::new()),
        Err(_) => (None, host),
    };
    Metadata {
        network: Network::Tcp,
        inbound_type: InboundType::Http,
        src_ip: Some(peer_addr.ip().to_canonical()),
        src_port: peer_addr.port(),
        dst_ip,
        dst_port: port,
        host: dst_host,
        in_name: route.name.to_owned(),
        in_ip: Some(local_addr.ip().to_canonical()),
        in_port: local_addr.port(),
        in_user: user,
        special_proxy: route.proxy.to_owned(),
        special_rules: route.rule.to_owned(),
        ..Default::default()
    }
}

fn basic_credentials(header: &str) -> Option<&str> {
    let (prefix, encoded) = header.split_at_checked(6)?;
    prefix.eq_ignore_ascii_case("Basic ").then_some(encoded)
}

fn decode_basic_credentials(encoded: &str) -> Option<(String, String)> {
    let bytes = BASE64_STD.decode(encoded).ok()?;
    let decoded = String::from_utf8(bytes).ok()?;
    let (user, pass) = decoded.split_once(':')?;
    Some((user.to_string(), pass.to_string()))
}

fn parse_authority(authority: &str, default_port: u16) -> io::Result<(String, u16)> {
    let trimmed = authority.trim();
    if let Some(rest) = trimmed.strip_prefix('[') {
        let (ip, after) = rest
            .split_once(']')
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "invalid IPv6 authority"))?;
        let port = after
            .strip_prefix(':')
            .map(|p| p.parse::<u16>())
            .transpose()
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "invalid port"))?
            .unwrap_or(default_port);
        return Ok((ip.to_string(), port));
    }
    if let Some((h, p)) = trimmed.rsplit_once(':')
        && !h.is_empty()
        && let Ok(port) = p.parse::<u16>()
    {
        return Ok((h.to_string(), port));
    }
    Ok((trimmed.to_string(), default_port))
}

fn parse_http_request_target(
    uri: &str,
    host_header: Option<&str>,
) -> io::Result<(String, u16, String)> {
    if let Some(rest) = uri.strip_prefix("http://") {
        let (auth, path) = match rest.split_once('/') {
            Some((a, p)) => (a, format!("/{p}")),
            None => (rest, "/".to_string()),
        };
        let (host, port) = parse_authority(auth, 80)?;
        return Ok((host, port, path));
    }
    let host_hdr = host_header.ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "plain HTTP proxy request missing Host header",
        )
    })?;
    let (host, port) = parse_authority(host_hdr, 80)?;
    Ok((host, port, uri.to_string()))
}

/// Standalone HTTP proxy listener (`port:`).
pub struct HttpListener {
    listener: TcpListener,
    local_addr: SocketAddr,
    name: String,
    auth: Option<Arc<AuthStore>>,
    tunnel: Arc<Tunnel>,
}

impl HttpListener {
    /// Binds a new HTTP proxy listener on `bind_addr`.
    pub async fn bind(
        bind_addr: SocketAddr,
        name: String,
        auth: Option<Arc<AuthStore>>,
        tunnel: Arc<Tunnel>,
    ) -> io::Result<Self> {
        let listener = TcpListener::bind(bind_addr).await?;
        let local_addr = listener.local_addr()?;
        Ok(Self {
            listener,
            local_addr,
            name,
            auth,
            tunnel,
        })
    }

    #[must_use]
    pub const fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    /// Runs the accept loop until the listener is dropped or cancelled.
    pub async fn serve(self) -> io::Result<()> {
        loop {
            let (stream, peer) = self.listener.accept().await?;
            let tunnel = Arc::clone(&self.tunnel);
            let auth = self.auth.clone();
            let local_addr = self.local_addr;
            let name = self.name.clone();
            tokio::spawn(async move {
                let _ = handle_http_conn(stream, peer, local_addr, &name, auth.as_deref(), tunnel)
                    .await;
            });
        }
    }
}
