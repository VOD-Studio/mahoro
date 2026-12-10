use std::fmt;
use std::future::Future;
use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;

use bytes::Bytes;
use futures_util::TryStreamExt;
use http::{HeaderValue, Method, Request, StatusCode, Uri, header};
use http_body_util::{BodyExt, Full, Limited};
use hyper::body::Incoming;
use hyper_util::client::legacy::Client;
use hyper_util::rt::{TokioExecutor, TokioIo, TokioTimer};
use mahoro_tls::client::{TlsClient, TlsClientOptions};
use percent_encoding::{AsciiSet, NON_ALPHANUMERIC, utf8_percent_encode};
use serde::{Deserialize, de::DeserializeOwned};
use serde_json::json;
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWrite, BufReader};
use tokio_util::io::StreamReader;
use tower_service::Service;
use url::Url;

use super::PunchMetadata;
use crate::http_connection::HttpConnection;

const REALM_ID_ESCAPE: &AsciiSet = &NON_ALPHANUMERIC
    .remove(b'-')
    .remove(b'_')
    .remove(b'.')
    .remove(b'~')
    .remove(b'$')
    .remove(b'&')
    .remove(b'+')
    .remove(b':')
    .remove(b'=')
    .remove(b'@');
const MAX_BODY: usize = 64 * 1024;

#[derive(Clone)]
pub struct ControlClient {
    endpoint: Arc<str>,
    token: Arc<str>,
    http: Client<Connector, Full<Bytes>>,
}

#[derive(Default, Deserialize)]
#[serde(default)]
pub struct Registration {
    pub session_id: String,
    pub ttl: u64,
}

pub struct PeerOffer {
    pub addresses: Vec<SocketAddr>,
    pub metadata: PunchMetadata,
}

pub fn enable_http_alpn(options: &mut TlsClientOptions) {
    if !options.alpn.iter().any(|protocol| protocol == "h2") {
        options.alpn.insert(0, "h2".to_owned());
    }
    if !options.alpn.iter().any(|protocol| protocol == "http/1.1") {
        options.alpn.push("http/1.1".to_owned());
    }
}

impl ControlClient {
    pub fn new<S, F>(
        server_url: &str,
        realm_id: &str,
        token: &str,
        tls: impl Fn() -> TlsClient + Send + Sync + 'static,
        dial: impl Fn(String, u16) -> F + Send + Sync + 'static,
    ) -> Self
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
        F: Future<Output = io::Result<S>> + Send + 'static,
    {
        let dial = move |host, port| {
            let future = dial(host, port);
            Box::pin(async move { Ok(Box::new(future.await?) as Box<dyn Stream>) }) as DialFuture
        };
        Self {
            endpoint: format!(
                "{}/v1/{}",
                server_url.trim_end_matches('/'),
                utf8_percent_encode(realm_id, REALM_ID_ESCAPE),
            )
            .into(),
            token: token.into(),
            http: Client::builder(TokioExecutor::new())
                .pool_timer(TokioTimer::new())
                .pool_idle_timeout(Duration::from_secs(90))
                .build(Connector {
                    dial: Arc::new(dial),
                    tls: Arc::new(tls),
                }),
        }
    }

    pub async fn register(&self, addresses: &[SocketAddr]) -> io::Result<Registration> {
        let payload = json!({ "addresses": addresses });
        let body = self
            .send(Method::POST, "", &self.token, Some(payload), false)
            .await?;
        parse(body).await
    }

    pub async fn heartbeat(
        &self,
        session: &str,
        addresses: Option<&[SocketAddr]>,
    ) -> io::Result<u64> {
        #[derive(Deserialize)]
        struct Heartbeat {
            #[serde(default)]
            ttl: u64,
        }
        let payload =
            addresses.map_or_else(|| json!({}), |addresses| json!({ "addresses": addresses }));
        let body = self
            .send(Method::POST, "/heartbeat", session, Some(payload), false)
            .await?;
        Ok(parse::<Heartbeat>(body).await?.ttl)
    }

    pub async fn deregister(&self, session: &str) -> io::Result<()> {
        let _body = self.send(Method::DELETE, "", session, None, false).await?;
        Ok(())
    }

    pub async fn connect(&self, addresses: &[SocketAddr]) -> io::Result<PeerOffer> {
        let metadata = PunchMetadata::random();
        let payload = json!({
            "addresses": addresses,
            "nonce": hex::encode(metadata.nonce),
            "obfs": hex::encode(metadata.key),
        });
        let body = self
            .send(Method::POST, "/connect", &self.token, Some(payload), false)
            .await?;
        parse::<PeerWire>(body).await?.try_into()
    }

    pub async fn respond(
        &self,
        session: &str,
        nonce: &[u8; 16],
        addresses: &[SocketAddr],
    ) -> io::Result<()> {
        let path = format!("/connects/{}", hex::encode(nonce));
        let _body = self
            .send(
                Method::POST,
                &path,
                session,
                Some(json!({ "addresses": addresses })),
                false,
            )
            .await?;
        Ok(())
    }

    pub async fn events(&self, session: &str) -> io::Result<EventStream> {
        let body = self
            .send(Method::GET, "/events", session, None, true)
            .await?;
        let stream = body.into_data_stream().map_err(io::Error::other);
        Ok(EventStream {
            reader: Box::new(BufReader::new(StreamReader::new(stream))),
            line: Vec::new(),
            data: Vec::new(),
        })
    }

    async fn send(
        &self,
        mut method: Method,
        suffix: &str,
        token: &str,
        payload: Option<serde_json::Value>,
        event_stream: bool,
    ) -> io::Result<Incoming> {
        let first_uri = format!("{}{suffix}", self.endpoint)
            .parse::<Uri>()
            .map_err(io::Error::other)?;
        let mut uri = first_uri.clone();
        let mut forward_token = true;
        let token = if token.is_empty() {
            None
        } else {
            let mut value =
                HeaderValue::from_str(&format!("Bearer {token}")).map_err(io::Error::other)?;
            value.set_sensitive(true);
            Some(value)
        };
        let mut payload = payload.map(|payload| Bytes::from(payload.to_string()));
        for _ in 0..10 {
            let mut request = Request::builder().method(method.clone()).uri(uri.clone());
            if payload.is_some() {
                request = request.header(header::CONTENT_TYPE, "application/json");
            }
            if let Some(token) = token.as_ref()
                && forward_token
            {
                request = request.header(header::AUTHORIZATION, token);
            }
            if event_stream {
                request = request.header(header::ACCEPT, "text/event-stream");
            }
            let body = Full::new(payload.clone().unwrap_or_default());
            let response = self
                .http
                .request(request.body(body).map_err(io::Error::other)?)
                .await
                .map_err(io::Error::other)?;
            let status = response.status();
            if matches!(
                status,
                StatusCode::MOVED_PERMANENTLY
                    | StatusCode::FOUND
                    | StatusCode::SEE_OTHER
                    | StatusCode::TEMPORARY_REDIRECT
                    | StatusCode::PERMANENT_REDIRECT
            ) && let Some(location) = response.headers().get(header::LOCATION)
            {
                let target = Url::parse(&uri.to_string())
                    .map_err(io::Error::other)?
                    .join(location.to_str().map_err(io::Error::other)?)
                    .map_err(io::Error::other)?;
                uri = target.as_str().parse().map_err(io::Error::other)?;
                forward_token &= may_forward_auth(&first_uri, &uri);
                if matches!(
                    status,
                    StatusCode::MOVED_PERMANENTLY | StatusCode::FOUND | StatusCode::SEE_OTHER
                ) && method != Method::GET
                {
                    method = Method::GET;
                    payload = None;
                }
                continue;
            }
            if status.is_success() {
                return Ok(response.into_body());
            }
            let detail = parse::<ErrorReply>(response.into_body())
                .await
                .unwrap_or_default();
            return Err(io::Error::other(StatusError { status, detail }));
        }
        Err(io::Error::other("stopped after 10 redirects"))
    }
}

async fn parse<T: DeserializeOwned>(body: Incoming) -> io::Result<T> {
    let bytes = Limited::new(body, MAX_BODY)
        .collect()
        .await
        .map_err(io::Error::other)?
        .to_bytes();
    serde_json::Deserializer::from_slice(&bytes)
        .into_iter()
        .next()
        .ok_or(io::ErrorKind::UnexpectedEof)?
        .map_err(io::Error::other)
}

fn may_forward_auth(first: &Uri, request: &Uri) -> bool {
    let (Some(first), Some(target)) = (first.host(), request.host()) else {
        return false;
    };
    let target = target.to_ascii_lowercase();
    target.eq_ignore_ascii_case(first)
        || target
            .strip_suffix(&first.to_ascii_lowercase())
            .is_some_and(|prefix| prefix.ends_with('.'))
}

pub struct EventStream {
    reader: Box<dyn tokio::io::AsyncBufRead + Unpin + Send>,
    line: Vec<u8>,
    data: Vec<u8>,
}

impl EventStream {
    pub async fn next_offer(&mut self) -> io::Result<PeerOffer> {
        let mut punch = false;
        loop {
            self.line.clear();
            let size = (&mut self.reader)
                .take(MAX_BODY as u64)
                .read_until(b'\n', &mut self.line)
                .await?;
            if size == 0 {
                return Err(io::ErrorKind::UnexpectedEof.into());
            }
            if size == MAX_BODY && !self.line.ends_with(b"\n") {
                return Err(io::Error::other("Realm event line is too long"));
            }
            let line = self.line.strip_suffix(b"\n").unwrap_or(&self.line);
            let line = line.strip_suffix(b"\r").unwrap_or(line);
            if line.is_empty() {
                let offer = if punch {
                    serde_json::from_slice::<PeerWire>(&self.data)
                        .ok()
                        .and_then(|wire| wire.try_into().ok())
                } else {
                    None
                };
                self.data.clear();
                punch = false;
                if let Some(offer) = offer {
                    return Ok(offer);
                }
                continue;
            }
            let Some(colon) = line.iter().position(|byte| *byte == b':') else {
                continue;
            };
            let value = &line[colon + 1..];
            let value = value.strip_prefix(b" ").unwrap_or(value);
            match &line[..colon] {
                b"event" => punch = value == b"punch",
                b"data" => {
                    if self.data.len() + value.len() + 1 > MAX_BODY {
                        return Err(io::Error::other("Realm event is too long"));
                    }
                    self.data.extend_from_slice(value);
                    self.data.push(b'\n');
                }
                _ => {}
            }
        }
    }
}

#[derive(Default, Deserialize)]
#[serde(default)]
struct PeerWire {
    addresses: Option<Vec<SocketAddr>>,
    nonce: String,
    obfs: String,
}

impl TryFrom<PeerWire> for PeerOffer {
    type Error = io::Error;

    fn try_from(wire: PeerWire) -> io::Result<Self> {
        Ok(Self {
            addresses: wire.addresses.unwrap_or_default(),
            metadata: PunchMetadata {
                nonce: decode("nonce", &wire.nonce)?,
                key: decode("obfs", &wire.obfs)?,
            },
        })
    }
}

fn decode<const N: usize>(name: &str, field: &str) -> io::Result<[u8; N]> {
    let bytes =
        hex::decode(field).map_err(|error| io::Error::other(format!("decode {name}: {error}")))?;
    bytes.try_into().map_err(|bytes: Vec<u8>| {
        io::Error::other(format!("invalid {name} length: {}", bytes.len()))
    })
}

#[derive(Debug)]
pub struct StatusError {
    pub status: StatusCode,
    detail: ErrorReply,
}

impl fmt::Display for StatusError {
    fn fmt(&self, output: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            output,
            "control {}/{}",
            self.status.as_u16(),
            self.detail.error
        )?;
        if !self.detail.message.is_empty() {
            write!(output, ": {}", self.detail.message)?;
        }
        Ok(())
    }
}

impl std::error::Error for StatusError {}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
struct ErrorReply {
    error: String,
    message: String,
}

trait Stream: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> Stream for T {}

type DialFuture = Pin<Box<dyn Future<Output = io::Result<Box<dyn Stream>>> + Send>>;
type Connection = TokioIo<HttpConnection<Box<dyn Stream>>>;

#[derive(Clone)]
struct Connector {
    dial: Arc<dyn Fn(String, u16) -> DialFuture + Send + Sync>,
    tls: Arc<dyn Fn() -> TlsClient + Send + Sync>,
}

impl Service<Uri> for Connector {
    type Response = Connection;
    type Error = io::Error;
    type Future = Pin<Box<dyn Future<Output = io::Result<Self::Response>> + Send>>;

    fn poll_ready(&mut self, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn call(&mut self, uri: Uri) -> Self::Future {
        let connector = self.clone();
        Box::pin(async move { connector.open(uri).await })
    }
}

impl Connector {
    async fn open(&self, uri: Uri) -> io::Result<Connection> {
        let secure = match uri.scheme_str() {
            Some("http") => false,
            Some("https") => true,
            _ => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "unsupported Realm control scheme",
                ));
            }
        };
        let host = uri
            .host()
            .ok_or(io::ErrorKind::InvalidInput)?
            .trim_matches(['[', ']']);
        let port = uri.port_u16().unwrap_or(if secure { 443 } else { 80 });
        let tcp = (self.dial)(host.to_owned(), port).await?;
        let (stream, h2): (Box<dyn Stream>, bool) = if secure {
            let connector = (self.tls)();
            let tls = tokio::time::timeout(Duration::from_secs(10), connector.connect(tcp, host))
                .await?
                .map_err(io::Error::other)?;
            let h2 = tls.get_ref().1.alpn_protocol() == Some(b"h2");
            (Box::new(tls), h2)
        } else {
            (tcp, false)
        };
        Ok(TokioIo::new(HttpConnection::new(stream, h2)))
    }
}
