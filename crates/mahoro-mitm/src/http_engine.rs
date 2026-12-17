//! Decoupled, streaming-by-default HTTP/1.1 Engine (ADR-017).
//!
//! Operates on any decrypted or plaintext async stream independently of TLS termination.

use std::fmt;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use http::header::{HOST, HeaderValue};
use http::{Response, StatusCode, Uri};
use http_body_util::BodyExt;
use hyper::body::Incoming;
use hyper::client::conn::http1::{self as client_http1, SendRequest};
use hyper::server::conn::http1 as server_http1;
use hyper::service::service_fn;
use hyper_util::rt::TokioIo;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::sync::Mutex;

use crate::MitmError;
use crate::interceptor::{
    BoxBody, Interceptor, RequestAction, RequestContext, ResponseAction, full_body,
};
use crate::upstream::{UpstreamDialer, UpstreamTarget, UpstreamTlsConnector};

/// Connection-level context passed into [`HttpEngine`] and [`crate::engine::MitmEngine`].
#[derive(Clone, Debug)]
pub struct ConnectionContext {
    /// Monotonic identifier of this connection.
    pub connection_id: u64,
    /// Peer address of the downstream client, when known.
    pub client_addr: Option<SocketAddr>,
    /// Target hostname or IP literal (from sniffing, metadata, or CONNECT authority).
    pub target_host: String,
    /// Optional resolved destination IP address.
    pub dst_ip: Option<IpAddr>,
    /// Target TCP port.
    pub target_port: u16,
    /// Whether the connection uses TLS upstream (and arrived via TLS MITM Interception).
    pub is_tls: bool,
    /// Client SNI hostname, when known.
    pub sni: Option<String>,
}

/// Decoupled HTTP Engine that forwards HTTP/1.1 streams through [`UpstreamDialer`]
/// and [`UpstreamTlsConnector`] while invoking [`Interceptor`] hooks.
pub struct HttpEngine {
    dialer: Arc<dyn UpstreamDialer>,
    upstream_tls: Arc<UpstreamTlsConnector>,
    interceptor: Arc<dyn Interceptor>,
}

impl fmt::Debug for HttpEngine {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HttpEngine")
            .field("upstream_tls", &self.upstream_tls)
            .finish_non_exhaustive()
    }
}

impl HttpEngine {
    /// Creates a new HTTP Engine wired to `dialer`, `upstream_tls`, and `interceptor`.
    #[must_use]
    pub fn new(
        dialer: Arc<dyn UpstreamDialer>,
        upstream_tls: Arc<UpstreamTlsConnector>,
        interceptor: Arc<dyn Interceptor>,
    ) -> Self {
        Self {
            dialer,
            upstream_tls,
            interceptor,
        }
    }

    /// Returns the configured [`UpstreamDialer`].
    #[must_use]
    pub fn dialer(&self) -> &Arc<dyn UpstreamDialer> {
        &self.dialer
    }

    /// Returns the configured [`UpstreamTlsConnector`].
    #[must_use]
    pub fn upstream_tls(&self) -> &Arc<UpstreamTlsConnector> {
        &self.upstream_tls
    }

    /// Serves a single decrypted or plaintext HTTP/1.1 client stream with keep-alive support.
    ///
    /// Request and response bodies are streamed without buffering.
    pub async fn serve_http1<IO>(&self, io: IO, ctx: ConnectionContext) -> Result<(), MitmError>
    where
        IO: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let state = Arc::new(ConnState {
            ctx,
            dialer: Arc::clone(&self.dialer),
            upstream_tls: Arc::clone(&self.upstream_tls),
            interceptor: Arc::clone(&self.interceptor),
            next_request_id: AtomicU64::new(1),
            upstream: Mutex::new(None),
        });

        let service = service_fn(move |req: hyper::Request<Incoming>| {
            let state = Arc::clone(&state);
            async move { Ok::<_, std::convert::Infallible>(handle_request(state, req).await) }
        });

        server_http1::Builder::new()
            .preserve_header_case(true)
            .keep_alive(true)
            .serve_connection(TokioIo::new(io), service)
            .await
            .map_err(|error| MitmError::Http(format!("HTTP/1.1 server error: {error}")))
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct UpstreamKey {
    host: String,
    port: u16,
    is_tls: bool,
    sni: Option<String>,
}

struct PooledUpstream {
    key: UpstreamKey,
    sender: SendRequest<BoxBody>,
}

struct ConnState {
    ctx: ConnectionContext,
    dialer: Arc<dyn UpstreamDialer>,
    upstream_tls: Arc<UpstreamTlsConnector>,
    interceptor: Arc<dyn Interceptor>,
    next_request_id: AtomicU64,
    upstream: Mutex<Option<PooledUpstream>>,
}

async fn handle_request(state: Arc<ConnState>, req: hyper::Request<Incoming>) -> Response<BoxBody> {
    let request_id = state.next_request_id.fetch_add(1, Ordering::Relaxed);
    let (parts, incoming_body) = req.into_parts();
    let req_ctx = RequestContext {
        connection_id: state.ctx.connection_id,
        request_id,
        client_addr: state.ctx.client_addr,
        host: state.ctx.target_host.clone(),
        dst_ip: state.ctx.dst_ip,
        port: state.ctx.target_port,
        is_tls: state.ctx.is_tls,
        sni: state.ctx.sni.clone(),
    };

    let mut head_req = http::Request::from_parts(parts, ());
    match state.interceptor.on_request(&req_ctx, &mut head_req).await {
        RequestAction::ShortCircuit(response) => return response,
        RequestAction::Continue => {}
    }

    let (mut parts, ()) = head_req.into_parts();
    let (target, key) = resolve_upstream_target(&state.ctx, &parts, state.upstream_tls.alpn());

    // Normalize absolute-form URI to origin-form when forwarding directly to an origin server.
    if parts.uri.authority().is_some() {
        let host_authority = parts
            .uri
            .authority()
            .expect("checked is_some")
            .as_str()
            .to_owned();
        if !parts.headers.contains_key(HOST)
            && let Ok(val) = HeaderValue::from_str(&host_authority)
        {
            parts.headers.insert(HOST, val);
        }
        let path_and_query = parts
            .uri
            .path_and_query()
            .map_or("/", http::uri::PathAndQuery::as_str);
        if let Ok(origin_uri) = path_and_query.parse::<Uri>() {
            parts.uri = origin_uri;
        }
    } else if !parts.headers.contains_key(HOST) {
        let default_port = if target.is_tls { 443 } else { 80 };
        let host_value = format_host_header(&target.host, target.port, default_port);
        if let Ok(val) = HeaderValue::from_str(&host_value) {
            parts.headers.insert(HOST, val);
        }
    }

    let body: BoxBody = incoming_body
        .map_err(|error| MitmError::Http(format!("read request body: {error}")))
        .boxed();
    let upstream_req = http::Request::from_parts(parts, body);

    let mut pooled = match acquire_upstream(&state, &target, &key).await {
        Ok(conn) => conn,
        Err(error) => return bad_gateway(&error),
    };

    let upstream_resp = match pooled.sender.send_request(upstream_req).await {
        Ok(resp) => resp,
        Err(error) => {
            return bad_gateway(&MitmError::Http(format!(
                "send upstream HTTP/1.1 request: {error}"
            )));
        }
    };

    // Return the sender to the pool immediately so it is not locked while streaming the body.
    if !pooled.sender.is_closed() {
        *state.upstream.lock().await = Some(pooled);
    }

    let (resp_parts, resp_incoming) = upstream_resp.into_parts();
    let mut head_resp = Response::from_parts(resp_parts, ());
    match state
        .interceptor
        .on_response(&req_ctx, &mut head_resp)
        .await
    {
        ResponseAction::Replace(replacement) => replacement,
        ResponseAction::Continue => {
            let (resp_parts, ()) = head_resp.into_parts();
            let resp_body: BoxBody = resp_incoming
                .map_err(|error| MitmError::Http(format!("read response body: {error}")))
                .boxed();
            Response::from_parts(resp_parts, resp_body)
        }
    }
}

async fn acquire_upstream(
    state: &ConnState,
    target: &UpstreamTarget,
    key: &UpstreamKey,
) -> Result<PooledUpstream, MitmError> {
    let existing = state.upstream.lock().await.take();
    if let Some(mut pooled) = existing
        && pooled.key == *key
        && !pooled.sender.is_closed()
        && pooled.sender.ready().await.is_ok()
    {
        return Ok(pooled);
    }

    let raw = state.dialer.dial(target).await?;
    let mut sender = if target.is_tls {
        let sni = target
            .sni
            .as_deref()
            .filter(|s| !s.is_empty())
            .unwrap_or(&target.host);
        let tls = state
            .upstream_tls
            .connect_with_alpn(raw, sni, &target.alpn)
            .await?;
        let (sender, conn) = client_http1::Builder::new()
            .preserve_header_case(true)
            .handshake(TokioIo::new(tls))
            .await
            .map_err(|error| MitmError::Http(format!("upstream HTTP/1.1 handshake: {error}")))?;
        tokio::spawn(async move {
            let _ = conn.await;
        });
        sender
    } else {
        let (sender, conn) = client_http1::Builder::new()
            .preserve_header_case(true)
            .handshake(TokioIo::new(raw))
            .await
            .map_err(|error| MitmError::Http(format!("upstream HTTP/1.1 handshake: {error}")))?;
        tokio::spawn(async move {
            let _ = conn.await;
        });
        sender
    };

    sender
        .ready()
        .await
        .map_err(|error| MitmError::Http(format!("upstream HTTP/1.1 sender not ready: {error}")))?;

    Ok(PooledUpstream {
        key: key.clone(),
        sender,
    })
}

fn resolve_upstream_target(
    ctx: &ConnectionContext,
    parts: &http::request::Parts,
    alpn: &[String],
) -> (UpstreamTarget, UpstreamKey) {
    let is_tls = match parts.uri.scheme_str() {
        Some(scheme) if scheme.eq_ignore_ascii_case("http") => false,
        Some(scheme) if scheme.eq_ignore_ascii_case("https") => true,
        _ => ctx.is_tls,
    };

    let (host, port) = if let Some(authority) = parts.uri.authority() {
        let default_port = if is_tls { 443 } else { 80 };
        (
            authority.host().to_owned(),
            authority.port_u16().unwrap_or(default_port),
        )
    } else if !ctx.target_host.is_empty() {
        (ctx.target_host.clone(), ctx.target_port)
    } else {
        (
            ctx.dst_ip.map(|ip| ip.to_string()).unwrap_or_default(),
            ctx.target_port,
        )
    };

    let host_changed = !host.eq_ignore_ascii_case(&ctx.target_host);
    let sni = if is_tls {
        if host_changed {
            Some(host.clone())
        } else {
            ctx.sni.clone().or_else(|| Some(host.clone()))
        }
    } else {
        None
    };

    let target_alpn = if alpn.is_empty() {
        vec!["http/1.1".to_owned()]
    } else {
        alpn.to_vec()
    };

    let target = UpstreamTarget {
        host: host.clone(),
        dst_ip: if host_changed { None } else { ctx.dst_ip },
        port,
        is_tls,
        sni: sni.clone(),
        alpn: target_alpn,
    };
    let key = UpstreamKey {
        host,
        port,
        is_tls,
        sni,
    };
    (target, key)
}

fn format_host_header(host: &str, port: u16, default_port: u16) -> String {
    let needs_brackets = host.contains(':') && !host.starts_with('[');
    if port == default_port {
        if needs_brackets {
            format!("[{host}]")
        } else {
            host.to_owned()
        }
    } else if needs_brackets {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    }
}

fn bad_gateway(error: &MitmError) -> Response<BoxBody> {
    Response::builder()
        .status(StatusCode::BAD_GATEWAY)
        .header(http::header::CONTENT_TYPE, "text/plain; charset=utf-8")
        .body(full_body(format!("Bad Gateway: {error}")))
        .expect("static 502 response is valid")
}
