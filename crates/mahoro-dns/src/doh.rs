//! DNS-over-HTTPS over TCP with HTTP/2 negotiation and connection reuse.

use std::future::Future;
use std::sync::{Arc, Mutex};
use std::time::Duration;

#[cfg(feature = "embed")]
use crate::resolver::request::{DriverExecutor, Drivers, isolated};
use base64::{
    Engine,
    engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
};
use hickory_proto::op::Message;
use hickory_proto::serialize::binary::BinDecodable;
use http_body_util::{BodyExt, Empty, Limited};
use hyper::body::{Bytes, Incoming};
use hyper::client::conn::{http1, http2};
use hyper::http::uri::Authority;
use hyper::{HeaderMap, Request, Response, StatusCode, Uri, header};
use hyper_util::rt::{TokioExecutor, TokioIo};
use mahoro_tls::client::{TlsClient, TlsClientOptions};
use percent_encoding::percent_decode_str;
use tokio::sync::watch;
use tokio::task::JoinSet;
use tokio::time::sleep;
use url::Url;

use crate::quic_socket::TlsUpstream;
use crate::resolver::DnsError;
use crate::upstream::{ClientPool, DnsStream};

pub(crate) const DNS_MEDIA_TYPE: &str = "application/dns-message";
pub(crate) const MAX_DOH_REQUESTS: u8 = 10;
const HTTP1_IDLE_TIMEOUT: Duration = Duration::from_secs(5 * 60);
const HTTP1_IDLE_PER_ORIGIN: usize = 2;

pub(crate) enum DohResponse {
    Answer(Message),
    Redirect(header::HeaderValue),
}

pub(crate) struct DohRequest {
    uri: Uri,
    id: u16,
    authorization: Option<header::HeaderValue>,
    referer: Option<header::HeaderValue>,
    redirects_left: u8,
}

impl DohRequest {
    pub fn new(
        target: &TlsUpstream,
        scheme: &str,
        path: &str,
        query: &[u8],
        authorization: Option<header::HeaderValue>,
    ) -> Result<Self, DnsError> {
        if !(12..=usize::from(u16::MAX)).contains(&query.len()) {
            return Err(DnsError::Proto("invalid DoH query size".into()));
        }
        let mut wire = query.to_vec();
        let id = u16::from_be_bytes([wire[0], wire[1]]);
        wire[..2].fill(0);
        let encoded = URL_SAFE_NO_PAD.encode(wire);
        let path = path.split_once('?').map_or(path, |(path, _)| path);
        let authority = if target.host.contains(':') {
            format!("[{}]:{}", target.host, target.port)
        } else {
            format!("{}:{}", target.host, target.port)
        };
        let uri = Uri::builder()
            .scheme(scheme)
            .authority(authority)
            .path_and_query(format!("{path}?dns={encoded}"))
            .build()
            .map_err(hyper_error)?;
        Ok(Self {
            uri,
            id,
            authorization,
            referer: None,
            redirects_left: MAX_DOH_REQUESTS - 1,
        })
    }

    pub fn is_https(&self) -> bool {
        self.uri.scheme_str() == Some("https")
    }

    pub fn authority(&self) -> &Authority {
        self.uri.authority().expect("DoH URI has an authority")
    }

    pub fn endpoint(&self) -> (&str, u16) {
        let host = self
            .uri
            .host()
            .expect("DoH URI has a host")
            .trim_matches(['[', ']']);
        let port = self
            .uri
            .port_u16()
            .unwrap_or(if self.is_https() { 443 } else { 80 });
        (host, port)
    }

    pub fn redirected(self, location: header::HeaderValue) -> Result<Self, DnsError> {
        if self.redirects_left == 0 {
            return Err(DnsError::ResolveFailed(format!(
                "stopped after {MAX_DOH_REQUESTS} DoH requests"
            )));
        }
        let location = location.to_str().map_err(hyper_error)?;
        let previous_uri = self.uri.to_string();
        let base = Url::parse(&previous_uri).map_err(hyper_error)?;
        let mut url = base.join(location).map_err(hyper_error)?;
        if !matches!(url.scheme(), "http" | "https") || url.host().is_none() {
            return Err(DnsError::ResolveFailed(
                "unsupported DoH redirect URL".into(),
            ));
        }
        // A relative reference inherits URL userinfo. An absolute URL
        // without userinfo does not, even when it names the same server.
        let inherits_authority = url.origin() == base.origin()
            && !matches!(
                location.trim_start().as_bytes(),
                [b'/' | b'\\', b'/' | b'\\', ..]
            )
            && matches!(
                Url::parse(location),
                Err(url::ParseError::RelativeUrlWithoutBase)
            );
        let authorization = basic_authorization(&url).or_else(|| {
            inherits_authority
                .then(|| self.authorization.clone())
                .flatten()
        });
        let _ = url.set_username("");
        let _ = url.set_password(None);
        url.set_fragment(None);
        let referer = if base.scheme() == "https" && url.scheme() == "http" {
            None
        } else {
            Some(header::HeaderValue::from_str(&previous_uri).map_err(hyper_error)?)
        };
        let mut uri: Uri = url.as_str().parse().map_err(hyper_error)?;
        if inherits_authority {
            let mut parts = uri.into_parts();
            parts.authority = Some(self.authority().clone());
            uri = Uri::from_parts(parts).map_err(hyper_error)?;
        }
        Ok(Self {
            uri,
            id: self.id,
            authorization,
            referer,
            redirects_left: self.redirects_left - 1,
        })
    }

    pub fn to_http(&self) -> Request<()> {
        let mut request = Request::new(());
        *request.uri_mut() = self.uri.clone();
        request.headers_mut().insert(
            header::ACCEPT,
            header::HeaderValue::from_static(DNS_MEDIA_TYPE),
        );
        if let Some(authorization) = &self.authorization {
            request
                .headers_mut()
                .insert(header::AUTHORIZATION, authorization.clone());
        }
        if let Some(referer) = &self.referer {
            request
                .headers_mut()
                .insert(header::REFERER, referer.clone());
        }
        request
    }

    pub fn restore_id(&self, mut response: Message) -> Message {
        response.metadata.id = self.id;
        response
    }
}

pub(crate) fn basic_authorization(url: &Url) -> Option<header::HeaderValue> {
    if url.username().is_empty() && url.password().is_none() {
        return None;
    }
    let mut credentials: Vec<u8> = percent_decode_str(url.username()).collect();
    credentials.push(b':');
    credentials.extend(percent_decode_str(url.password().unwrap_or_default()));
    let mut value =
        header::HeaderValue::from_str(&format!("Basic {}", STANDARD.encode(credentials)))
            .expect("base64 credentials are a valid HTTP header");
    value.set_sensitive(true);
    Some(value)
}

#[derive(Debug, Default)]
pub(crate) struct DohPlainPool(ClientPool<TlsUpstream, PlainDohClient>);

impl DohPlainPool {
    pub fn reset(&self) {
        self.0.reset();
    }

    pub async fn exchange<F>(
        &self,
        target: TlsUpstream,
        request: &DohRequest,
        open: impl Fn() -> F,
    ) -> Result<DohResponse, DnsError>
    where
        F: Future<Output = Result<Box<dyn DnsStream>, DnsError>>,
    {
        #[cfg(feature = "embed")]
        if isolated() {
            return PlainDohClient::default().exchange(request, open).await;
        }
        let client = self.0.client(target, |_| Ok(PlainDohClient::default()))?;
        client.exchange(request, open).await
    }
}

#[derive(Debug, Default)]
struct PlainDohClient {
    idle: Mutex<Vec<PlainConnection>>,
}

impl PlainDohClient {
    async fn exchange<F>(
        &self,
        request: &DohRequest,
        open: impl Fn() -> F,
    ) -> Result<DohResponse, DnsError>
    where
        F: Future<Output = Result<Box<dyn DnsStream>, DnsError>>,
    {
        let idle_connection = {
            let mut idle = self.idle.lock().expect("plain DoH idle connection lock");
            idle.retain(|connection| !connection.sender.is_closed());
            idle.pop()
        };
        let reused = idle_connection.is_some();
        let mut connection = match idle_connection {
            Some(reused) => reused,
            None => PlainConnection::open(open().await?).await?,
        };
        connection.idle.send_replace(false);
        let message = http1_request(request)?;
        let response = match connection.send(message).await {
            Ok(response) => response,
            Err(error) if !reused => return Err(hyper_error(error)),
            Err(_) => {
                connection = PlainConnection::open(open().await?).await?;
                connection
                    .send(http1_request(request)?)
                    .await
                    .map_err(hyper_error)?
            }
        };
        let result = read_response(response).await;
        if matches!(&result, Ok(DohResponse::Answer(_))) && !connection.sender.is_closed() {
            let mut idle = self.idle.lock().expect("plain DoH idle connection lock");
            idle.retain(|connection| !connection.sender.is_closed());
            if idle.len() < HTTP1_IDLE_PER_ORIGIN {
                connection.idle.send_replace(true);
                idle.push(connection);
            }
        }
        result
    }
}

#[derive(Debug)]
struct PlainConnection {
    sender: http1::SendRequest<Empty<Bytes>>,
    idle: watch::Sender<bool>,
    _driver: JoinSet<()>,
}

impl PlainConnection {
    async fn open(stream: impl DnsStream + 'static) -> Result<Self, DnsError> {
        let (sender, connection) = http1::handshake(TokioIo::new(stream))
            .await
            .map_err(hyper_error)?;
        let (idle, mut state) = watch::channel(false);
        let mut driver = JoinSet::new();
        driver.spawn(async move {
            tokio::pin!(connection);
            loop {
                let is_idle = *state.borrow_and_update();
                tokio::select! {
                    _ = &mut connection => break,
                    changed = state.changed() => {
                        if changed.is_err() {
                            break;
                        }
                    }
                    _ = sleep(HTTP1_IDLE_TIMEOUT), if is_idle => break,
                }
            }
        });
        Ok(Self {
            sender,
            idle,
            _driver: driver,
        })
    }

    async fn send(
        &mut self,
        message: Request<Empty<Bytes>>,
    ) -> Result<Response<Incoming>, hyper::Error> {
        self.sender.ready().await?;
        self.sender.send_request(message).await
    }
}

#[derive(Debug, Default)]
pub(crate) struct DohTcpPool(ClientPool<(TlsUpstream, bool), DohTcpClient>);

impl DohTcpPool {
    pub(crate) fn reset(&self) {
        self.0.reset();
    }

    pub async fn exchange<F>(
        &self,
        target: TlsUpstream,
        tls: &TlsClientOptions,
        allow_http2: bool,
        request: &DohRequest,
        open: impl Fn() -> F,
    ) -> Result<DohResponse, DnsError>
    where
        F: Future<Output = Result<Box<dyn DnsStream>, DnsError>>,
    {
        #[cfg(feature = "embed")]
        if isolated() {
            return DohTcpClient::new(&target, tls, allow_http2)?
                .exchange(request, &open)
                .await;
        }
        let client = self.0.client((target, allow_http2), |(target, h2)| {
            DohTcpClient::new(target, tls, *h2)
        })?;
        client.exchange(request, &open).await
    }
}

#[derive(Debug)]
struct DohTcpClient {
    tls: TlsClient,
    host: String,
    http2: tokio::sync::Mutex<Option<Arc<Http2Session>>>,
}

#[derive(Debug)]
struct Http2Session {
    sender: http2::SendRequest<Empty<Bytes>>,
    _driver: JoinSet<()>,
    #[cfg(feature = "embed")]
    _private: Option<Drivers>,
}

#[cfg(feature = "embed")]
#[derive(Clone)]
struct Http2Executor(Option<DriverExecutor>);

#[cfg(feature = "embed")]
impl<F: Future<Output = ()> + Send + 'static> hyper::rt::Executor<F> for Http2Executor {
    fn execute(&self, work: F) {
        match &self.0 {
            Some(executor) => executor.run(work),
            None => hyper::rt::Executor::execute(&TokioExecutor::new(), work),
        }
    }
}

impl DohTcpClient {
    fn new(
        target: &TlsUpstream,
        tls: &TlsClientOptions,
        allow_http2: bool,
    ) -> Result<Self, DnsError> {
        let mut tls = tls.clone();
        tls.alpn = vec!["http/1.1".to_owned()];
        if allow_http2 {
            tls.alpn.insert(0, "h2".to_owned());
        }
        tls.skip_cert_verify |= target.security.skip_cert_verify;
        let config = TlsClient::rustls_config(&tls, target.security.certificate_name.as_deref())
            .map_err(|error| DnsError::ResolveFailed(error.to_string()))?;
        Ok(Self {
            tls: TlsClient::from_rustls_config(config, tls.server_name),
            host: target.host.clone(),
            http2: tokio::sync::Mutex::new(None),
        })
    }

    async fn exchange<F>(
        &self,
        request: &DohRequest,
        open: &impl Fn() -> F,
    ) -> Result<DohResponse, DnsError>
    where
        F: Future<Output = Result<Box<dyn DnsStream>, DnsError>>,
    {
        let mut state = self.http2.lock().await;
        let session = if let Some(session) =
            state.as_ref().filter(|session| !session.sender.is_closed())
        {
            session.clone()
        } else {
            *state = None;
            drop(state);
            let tls = self
                .tls
                .connect(open().await?, &self.host)
                .await
                .map_err(|error| DnsError::ResolveFailed(error.to_string()))?;
            if tls.get_ref().1.alpn_protocol() != Some(b"h2") {
                return exchange_http1(tls, request).await;
            }
            state = self.http2.lock().await;
            if let Some(session) = state.as_ref().filter(|session| !session.sender.is_closed()) {
                session.clone()
            } else {
                #[cfg(feature = "embed")]
                let private = isolated().then(Drivers::default);
                #[cfg(feature = "embed")]
                let executor = Http2Executor(private.as_ref().map(DriverExecutor::new));
                #[cfg(not(feature = "embed"))]
                let executor = TokioExecutor::new();
                let (sender, connection) = http2::handshake(executor, TokioIo::new(tls))
                    .await
                    .map_err(hyper_error)?;
                let mut tasks = JoinSet::new();
                tasks.spawn(async move {
                    let _ = connection.await;
                });
                let session = Arc::new(Http2Session {
                    sender,
                    _driver: tasks,
                    #[cfg(feature = "embed")]
                    _private: private,
                });
                *state = Some(session.clone());
                session
            }
        };
        drop(state);

        let request = request.to_http().map(|()| Empty::new());
        let response = session.sender.clone().send_request(request).await;
        let result = match response {
            Ok(response) => read_response(response).await,
            Err(error) => Err(hyper_error(error)),
        };
        if result.is_err() {
            let mut state = self.http2.lock().await;
            if state
                .as_ref()
                .is_some_and(|current| Arc::ptr_eq(current, &session))
            {
                *state = None;
            }
        }
        result
    }
}

fn http1_request(request: &DohRequest) -> Result<Request<Empty<Bytes>>, DnsError> {
    let mut message = request.to_http().map(|()| Empty::<Bytes>::new());
    let authority = request.authority();
    let path = request.uri.path_and_query().expect("DoH URI has a path");
    *message.uri_mut() = Uri::from(path.clone());
    message.headers_mut().insert(
        header::HOST,
        header::HeaderValue::from_str(authority.as_str()).map_err(hyper_error)?,
    );
    Ok(message)
}

async fn exchange_http1(
    stream: impl DnsStream + 'static,
    request: &DohRequest,
) -> Result<DohResponse, DnsError> {
    let mut message = http1_request(request)?;
    message.headers_mut().insert(
        header::CONNECTION,
        header::HeaderValue::from_static("close"),
    );
    let (mut sender, connection) = http1::handshake(TokioIo::new(stream))
        .await
        .map_err(hyper_error)?;
    let mut tasks = JoinSet::new();
    tasks.spawn(connection);
    let response = sender.send_request(message).await.map_err(hyper_error)?;
    read_response(response).await
}

async fn read_response(response: Response<Incoming>) -> Result<DohResponse, DnsError> {
    if let Some(redirect) = redirect_location(response.status(), response.headers()) {
        return Ok(redirect);
    }
    if response.status() != StatusCode::OK {
        return Err(DnsError::ResolveFailed(format!(
            "DoH server returned HTTP {}",
            response.status().as_u16()
        )));
    }
    let wire = Limited::new(response.into_body(), usize::from(u16::MAX))
        .collect()
        .await
        .map_err(hyper_error)?
        .to_bytes();
    decode_doh_response(&wire).map(DohResponse::Answer)
}

pub(crate) fn redirect_location(status: StatusCode, headers: &HeaderMap) -> Option<DohResponse> {
    matches!(status.as_u16(), 301 | 302 | 303 | 307 | 308)
        .then(|| headers.get(header::LOCATION))
        .flatten()
        .filter(|location| !location.is_empty())
        .map(|location| DohResponse::Redirect(location.clone()))
}

pub(crate) fn decode_doh_response(wire: &[u8]) -> Result<Message, DnsError> {
    let response = Message::from_bytes(wire).map_err(hyper_error)?;
    if response.metadata.id != 0 {
        return Err(DnsError::Proto("unmatched DoH transaction ID".into()));
    }
    Ok(response)
}

fn hyper_error(error: impl std::fmt::Display) -> DnsError {
    DnsError::Proto(error.to_string())
}

#[cfg(test)]
mod tests {
    use std::cell::Cell;
    use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream};

    use super::*;
    use crate::upstream::MAX_POOLED_CLIENTS;

    async fn exchange(
        pool: &DohPlainPool,
        origin: usize,
        existing: Option<DuplexStream>,
    ) -> DuplexStream {
        let target = TlsUpstream {
            host: format!("redirect-{origin}.test"),
            port: 80,
            security: Default::default(),
            route: None,
        };
        let request = DohRequest::new(&target, "http", "/dns-query", &[0; 12], None).unwrap();
        let stream = Cell::new(None);
        let mut peer = existing.unwrap_or_else(|| {
            let (client, peer) = tokio::io::duplex(1024);
            stream.set(Some(client));
            peer
        });
        let exchange = pool.exchange(target, &request, || {
            let client = stream
                .take()
                .expect("hot origin should reuse its connection");
            std::future::ready(Ok(Box::new(client) as Box<dyn DnsStream>))
        });
        let (response, ()) = tokio::join!(exchange, async {
            let mut head = Vec::new();
            while !head.ends_with(b"\r\n\r\n") {
                head.push(peer.read_u8().await.unwrap());
            }
            peer.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 12\r\n\r\n")
                .await
                .unwrap();
            peer.write_all(&[0; 12]).await.unwrap();
        });
        assert!(matches!(response.unwrap(), DohResponse::Answer(_)));
        peer
    }

    #[tokio::test]
    async fn origin_churn_closes_cold_doh_connections_but_reuses_recent_ones() {
        let pool = DohPlainPool::default();
        let hot = exchange(&pool, 0, None).await;
        let mut cold = exchange(&pool, 1, None).await;
        let mut peers = Vec::new();
        for origin in 2..MAX_POOLED_CLIENTS.get() {
            peers.push(exchange(&pool, origin, None).await);
        }
        let hot = exchange(&pool, 0, Some(hot)).await;
        peers.push(exchange(&pool, MAX_POOLED_CLIENTS.get(), None).await);
        let read = tokio::time::timeout(Duration::from_secs(1), cold.read(&mut [0])).await;
        assert_eq!(
            read.expect("eviction must stop the idle driver").unwrap(),
            0
        );
        exchange(&pool, 0, Some(hot)).await;
    }
}
