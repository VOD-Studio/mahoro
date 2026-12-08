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

/// Handles a single accepted HTTP proxy connection (used by both `HttpListener` and `MixedListener`).
pub async fn handle_http_conn<IO>(
    mut stream: IO,
    peer_addr: SocketAddr,
    local_addr: SocketAddr,
    inbound_name: &str,
    auth: Option<&AuthStore>,
    tunnel: Arc<Tunnel>,
) -> io::Result<()>
where
    IO: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let mut header_buf = Vec::with_capacity(1024);
    let mut byte = [0u8; 1];
    let mut found = false;
    while header_buf.len() < 16 * 1024 {
        let n = stream.read(&mut byte).await?;
        if n == 0 {
            return Ok(());
        }
        header_buf.push(byte[0]);
        if header_buf.ends_with(b"\r\n\r\n") {
            found = true;
            break;
        }
    }
    if !found {
        let _ = stream
            .write_all(b"HTTP/1.1 400 Bad Request\r\nConnection: close\r\n\r\n")
            .await;
        return Ok(());
    }

    let head_str = String::from_utf8_lossy(&header_buf);
    let mut lines = head_str.split("\r\n");
    let request_line = lines.next().unwrap_or("");
    let mut parts = request_line.split_whitespace();
    let method = parts.next().unwrap_or("");
    let target_uri = parts.next().unwrap_or("");
    let version = parts.next().unwrap_or("HTTP/1.1");

    let mut proxy_auth_header: Option<&str> = None;
    let mut host_header: Option<&str> = None;
    let mut forward_headers: Vec<&str> = Vec::new();
    for line in lines {
        if line.is_empty() {
            continue;
        }
        if let Some((k, v)) = line.split_once(':') {
            if k.eq_ignore_ascii_case("proxy-authorization") {
                proxy_auth_header = Some(v.trim());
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

    // Verify optional Basic Proxy-Authorization
    let mut authed_user = String::new();
    if let Some(store) = auth
        && !store.is_empty()
    {
        let verified = proxy_auth_header
            .and_then(parse_basic_auth)
            .and_then(|(u, p)| store.verify(&u, &p).then_some(u));
        match verified {
            Some(u) => authed_user = u,
            None => {
                let _ = stream
                    .write_all(
                        b"HTTP/1.1 407 Proxy Authentication Required\r\n\
                          Proxy-Authenticate: Basic realm=\"mahoro\"\r\n\
                          Connection: close\r\n\r\n",
                    )
                    .await;
                return Ok(());
            }
        }
    }

    if method.eq_ignore_ascii_case("CONNECT") {
        let (host, port) = parse_authority(target_uri, 443)?;
        stream
            .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
            .await?;
        stream.flush().await?;

        let mut meta = build_metadata(host, port, peer_addr, local_addr, inbound_name, authed_user);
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

        let meta = build_metadata(host, port, peer_addr, local_addr, inbound_name, authed_user);
        let prefixed = PrefixedStream::new(rewritten.into_bytes(), stream);
        tunnel.handle_tcp(prefixed, meta).await
    }
}

fn build_metadata(
    host: String,
    port: u16,
    peer_addr: SocketAddr,
    local_addr: SocketAddr,
    inbound_name: &str,
    user: String,
) -> Metadata {
    let (dst_ip, dst_host) = match host.parse::<IpAddr>() {
        Ok(ip) => (Some(ip), String::new()),
        Err(_) => (None, host),
    };
    Metadata {
        network: Network::Tcp,
        inbound_type: InboundType::Http,
        src_ip: Some(peer_addr.ip()),
        src_port: peer_addr.port(),
        dst_ip,
        dst_port: port,
        host: dst_host,
        in_name: inbound_name.to_string(),
        in_ip: Some(local_addr.ip()),
        in_port: local_addr.port(),
        in_user: user,
        ..Default::default()
    }
}

fn parse_basic_auth(header: &str) -> Option<(String, String)> {
    let encoded = header
        .strip_prefix("Basic ")
        .or_else(|| header.strip_prefix("basic "))?;
    let bytes = BASE64_STD.decode(encoded.trim()).ok()?;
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
