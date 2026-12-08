//! HTTP/1 upgrades for proxy listeners.

use std::collections::HashSet;
use std::convert::Infallible;
use std::io;
use std::sync::Mutex;
use std::time::Duration;

use base64::Engine as _;
use base64::alphabet;
use base64::engine::general_purpose::{GeneralPurpose, NO_PAD};
use http_body_util::Full;
use hyper::body::{Bytes, Incoming};
use hyper::header::{
    ALLOW, CONNECTION, CONTENT_TYPE, HOST, HeaderValue, LOCATION, SEC_WEBSOCKET_ACCEPT,
    SEC_WEBSOCKET_KEY, SEC_WEBSOCKET_PROTOCOL, UPGRADE,
};
use hyper::http::uri::Authority;
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper::upgrade::{OnUpgrade, Upgraded};
use hyper::{Method, Request, Response, StatusCode};
use hyper_util::rt::{TokioIo, TokioTimer};
use mahoro_transport::ws::compute_ws_accept;
use percent_encoding::percent_decode_str;
use tokio::io::{AsyncRead, AsyncWrite};

pub(crate) struct ProxyUpgrade {
    pub stream: TokioIo<Upgraded>,
    pub framed: bool,
    pub early_data: Vec<u8>,
}

pub(crate) async fn serve<IO>(io: IO, pattern: &str) -> io::Result<Option<ProxyUpgrade>>
where
    IO: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let route = Pattern::parse(pattern)?;
    let upgrade = Mutex::new(None);
    http1::Builder::new()
        .timer(TokioTimer::new())
        .header_read_timeout(Duration::from_secs(30))
        .serve_connection(
            TokioIo::new(io),
            service_fn(|request| async { Ok::<_, Infallible>(handle(request, &route, &upgrade)) }),
        )
        .with_upgrades()
        .await
        .map_err(io::Error::other)?;
    let Some((upgrade, framed, early_data)) = upgrade.into_inner().unwrap() else {
        return Ok(None);
    };
    let stream = TokioIo::new(upgrade.await.map_err(io::Error::other)?);
    Ok(Some(ProxyUpgrade {
        stream,
        framed,
        early_data,
    }))
}

type PendingUpgrade = (OnUpgrade, bool, Vec<u8>);

fn handle(
    mut request: Request<Incoming>,
    route: &Pattern,
    upgrade: &Mutex<Option<PendingUpgrade>>,
) -> Response<Full<Bytes>> {
    let original = request.uri().path();
    let mut path = clean_path(original);
    let host = request
        .uri()
        .authority()
        .cloned()
        .or_else(|| Authority::try_from(request.headers().get(HOST)?.as_bytes()).ok());
    let host = host.as_ref().map_or("", Authority::host);
    let matches_host = route.host.is_empty() || route.host == host;
    let matches_method = route.accepts(request.method());
    if matches_host && matches_method && !path.ends_with('/') {
        let with_slash = format!("{path}/");
        if !route.matches(&path) && route.matches(&with_slash) {
            path = with_slash;
        }
    }
    if path != original {
        if let Some(query) = request.uri().query() {
            path.push('?');
            path.push_str(query);
        }
        let mut response = response(StatusCode::TEMPORARY_REDIRECT, "");
        if let Ok(location) = HeaderValue::from_str(&path) {
            response.headers_mut().insert(LOCATION, location);
        }
        return response;
    }
    if !matches_host || !route.matches(&path) {
        return response(StatusCode::NOT_FOUND, "404 page not found\n");
    }
    if !matches_method {
        let mut response = response(StatusCode::METHOD_NOT_ALLOWED, "Method Not Allowed\n");
        let allow = match route.method.as_ref() {
            Some(&Method::GET) => HeaderValue::from_static("GET, HEAD"),
            Some(method) => HeaderValue::from_str(method.as_str()).unwrap(),
            None => unreachable!("unrestricted route always matches"),
        };
        response.headers_mut().insert(ALLOW, allow);
        return response;
    }
    let headers = request.headers();
    if !headers
        .get(UPGRADE)
        .is_some_and(|value| value == "websocket")
    {
        return response(StatusCode::BAD_REQUEST, "expected websocket upgrade\n");
    }
    let key = headers
        .get(SEC_WEBSOCKET_KEY)
        .and_then(|value| value.to_str().ok())
        .unwrap_or("");
    let accept = (!key.is_empty()).then(|| compute_ws_accept(key));
    let early_data = headers
        .get(SEC_WEBSOCKET_PROTOCOL)
        .and_then(|header| header.to_str().ok())
        .map(|header| {
            let value = header.replace('+', "-").replace('/', "_").replace('=', "");
            EARLY_DATA.decode(value).unwrap_or_default()
        })
        .unwrap_or_default();
    *upgrade.lock().unwrap() = Some((
        hyper::upgrade::on(&mut request),
        accept.is_some(),
        early_data,
    ));
    let mut response = Response::new(Full::default());
    *response.status_mut() = StatusCode::SWITCHING_PROTOCOLS;
    let headers = response.headers_mut();
    headers.insert(CONNECTION, HeaderValue::from_static("upgrade"));
    headers.insert(UPGRADE, HeaderValue::from_static("websocket"));
    if let Some(accept) = accept {
        headers.insert(
            SEC_WEBSOCKET_ACCEPT,
            HeaderValue::from_str(&accept).unwrap(),
        );
    }
    response
}

const EARLY_DATA: GeneralPurpose = GeneralPurpose::new(
    &alphabet::URL_SAFE,
    NO_PAD.with_decode_allow_trailing_bits(true),
);

fn response(status: StatusCode, body: &'static str) -> Response<Full<Bytes>> {
    let mut response = Response::new(Full::new(Bytes::from_static(body.as_bytes())));
    *response.status_mut() = status;
    response.headers_mut().insert(
        CONTENT_TYPE,
        HeaderValue::from_static("text/plain; charset=utf-8"),
    );
    response
}

#[derive(Debug)]
struct Pattern {
    method: Option<Method>,
    host: String,
    segments: Vec<Segment>,
}

#[derive(Debug)]
enum Segment {
    Literal(Vec<u8>),
    Single,
    Remainder,
}

impl Pattern {
    fn parse(pattern: &str) -> io::Result<Self> {
        let invalid = || {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid WebSocket listener path",
            )
        };
        let (method, pattern) = match pattern.split_once([' ', '\t']) {
            Some((method, rest)) => (
                Some(Method::from_bytes(method.as_bytes()).map_err(|_| invalid())?),
                rest.trim_start_matches([' ', '\t']),
            ),
            None => (None, pattern),
        };
        let (host, path) = pattern.split_once('/').ok_or_else(invalid)?;
        let mut names = HashSet::new();
        let mut parts = path.split('/').peekable();
        let mut segments = Vec::new();
        while let Some(part) = parts.next() {
            let last = parts.peek().is_none();
            let segment = if part == "{$}" && last {
                Segment::Literal(Vec::new())
            } else if let Some(wildcard) = part
                .strip_prefix('{')
                .and_then(|part| part.strip_suffix('}'))
            {
                let (name, rest) = wildcard
                    .strip_suffix("...")
                    .map_or((wildcard, false), |name| (name, true));
                let mut chars = name.chars();
                if !chars.next().is_some_and(|c| c.is_alphabetic() || c == '_')
                    || !chars.all(|c| c.is_alphanumeric() || c == '_')
                    || !names.insert(name)
                    || (rest && !last)
                {
                    return Err(invalid());
                }
                if rest {
                    Segment::Remainder
                } else {
                    Segment::Single
                }
            } else if part.contains('{') {
                return Err(invalid());
            } else if part.is_empty() && last {
                Segment::Remainder
            } else {
                Segment::Literal(percent_decode_str(part).collect())
            };
            segments.push(segment);
        }
        Ok(Self {
            method,
            host: host.to_owned(),
            segments,
        })
    }

    fn accepts(&self, method: &Method) -> bool {
        self.method.as_ref().is_none_or(|expected| {
            expected == method || (expected == Method::GET && method == Method::HEAD)
        })
    }

    fn matches(&self, path: &str) -> bool {
        let mut parts = path.strip_prefix('/').unwrap_or(path).split('/');
        for segment in &self.segments {
            let Some(part) = parts.next() else {
                return false;
            };
            match segment {
                Segment::Literal(literal)
                    if percent_decode_str(part).eq(literal.iter().copied()) => {}
                Segment::Single if !part.is_empty() => {}
                Segment::Remainder => return true,
                _ => return false,
            }
        }
        parts.next().is_none()
    }
}

fn clean_path(path: &str) -> String {
    let mut segments = Vec::new();
    for part in path.split('/') {
        match part {
            "" | "." => {}
            ".." => {
                segments.pop();
            }
            part => segments.push(part),
        }
    }
    let mut clean = format!("/{}", segments.join("/"));
    if !segments.is_empty() && path.ends_with('/') {
        clean.push('/');
    }
    clean
}
