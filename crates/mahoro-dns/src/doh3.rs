//! DNS-over-HTTPS using a persistent HTTP/3 connection per upstream.

use std::fmt::{self, Display};
use std::future::Future;
use std::net::SocketAddr;
use std::num::NonZeroUsize;
use std::sync::Arc;
use std::time::Duration;

use crate::quic_socket::Endpoint;
use h3::client::SendRequest;
use h3::error::StreamError;
use hickory_proto::op::Message;
use hyper::body::{Buf, Bytes};
use hyper::http::uri::Authority;
use hyper::{StatusCode, Version, header};
use lru::LruCache;
use mahoro_tls::client::TlsClientOptions;
use mahoro_transport::{Http3Connection, Http3OpenStreams};
use quinn_jls::{ClientConfig, Connection};
use tokio::task::JoinSet;

use crate::doh::{
    DohRequest, DohResponse, MAX_DOH_REQUESTS, decode_doh_response, redirect_location,
};
use crate::quic_socket::{TlsUpstream, retry_connection};
use crate::resolver::DnsError;
use crate::upstream::ClientPool;

#[derive(Default)]
pub(crate) struct Doh3Pool(ClientPool<(TlsUpstream, bool), Doh3Client>);

impl fmt::Debug for Doh3Pool {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Doh3Pool").finish_non_exhaustive()
    }
}

impl Doh3Pool {
    pub(crate) fn reset(&self) {
        self.0.reset();
    }

    pub fn client(
        &self,
        target: TlsUpstream,
        tls: &TlsClientOptions,
        prefer_h3: bool,
    ) -> Result<Arc<Doh3Client>, DnsError> {
        #[cfg(feature = "embed")]
        if crate::resolver::request::isolated() {
            return Doh3Client::new(&target, tls).map(Arc::new);
        }
        self.0.client((target, prefer_h3), |(target, _)| {
            Doh3Client::new(target, tls)
        })
    }
}

pub(crate) struct Doh3Client {
    config: ClientConfig,
    server_name: String,
    sessions: tokio::sync::Mutex<LruCache<Authority, Doh3Sender>>,
    prefer_h3: tokio::sync::Mutex<Option<bool>>,
}

// Redirects share the original dial address but not the HTTP authority.
// A live stream must keep its carrier and drivers alive across LRU eviction.
#[derive(Clone)]
struct Doh3Sender {
    sender: SendRequest<Http3OpenStreams, Bytes>,
    session: Arc<Doh3Session>,
}

struct Doh3Session {
    connection: Connection,
    _endpoint: Endpoint,
    _driver: JoinSet<()>,
}

impl Drop for Doh3Session {
    fn drop(&mut self) {
        self.connection.close(0x100u16.into(), b"");
    }
}

impl Doh3Client {
    fn new(target: &TlsUpstream, tls: &TlsClientOptions) -> Result<Self, DnsError> {
        Ok(Self {
            config: target.client_config("h3", tls, quinn_jls::TransportConfig::default())?,
            server_name: target.server_name(tls).to_owned(),
            // Keep up to one full redirect chain warm per upstream.
            sessions: tokio::sync::Mutex::new(LruCache::new(
                NonZeroUsize::new(usize::from(MAX_DOH_REQUESTS)).unwrap(),
            )),
            prefer_h3: tokio::sync::Mutex::new(None),
        })
    }

    pub async fn exchange<F>(
        &self,
        timeout: Duration,
        mut request: DohRequest,
        open: impl Fn() -> F,
    ) -> Result<Message, DnsError>
    where
        F: Future<Output = Result<(Endpoint, SocketAddr), DnsError>>,
    {
        let exchange = async {
            loop {
                if !request.is_https() {
                    return Err(doh3_error("redirect requires HTTPS"));
                }
                match self.exchange_request(&request, &open).await? {
                    DohResponse::Answer(message) => return Ok(request.restore_id(message)),
                    DohResponse::Redirect(location) => request = request.redirected(location)?,
                }
            }
        };
        tokio::time::timeout(timeout, exchange)
            .await
            .map_err(|_| doh3_error("query timed out"))?
    }

    pub async fn prefer_http3<F>(
        &self,
        authority: &Authority,
        open: &impl Fn() -> F,
        tcp_probe: impl Future<Output = Result<(), DnsError>>,
    ) -> bool
    where
        F: Future<Output = Result<(Endpoint, SocketAddr), DnsError>>,
    {
        let mut preferred = self.prefer_h3.lock().await;
        if let Some(preference) = *preferred {
            return preference;
        }
        let preference = tokio::select! {
            quic = self.sender(authority, open) => quic.is_ok(),
            tls = tcp_probe => tls.is_err(),
        };
        *preferred = Some(preference);
        preference
    }

    pub async fn reset_preference(&self) {
        *self.prefer_h3.lock().await = None;
    }

    async fn exchange_request<F>(
        &self,
        request: &DohRequest,
        open: &impl Fn() -> F,
    ) -> Result<DohResponse, DnsError>
    where
        F: Future<Output = Result<(Endpoint, SocketAddr), DnsError>>,
    {
        let authority = request.authority();
        let (mut active, reused) = self.sender(authority, open).await?;
        let mut retries = if reused { 2 } else { 0 };
        loop {
            match send_request(&mut active.sender, request).await {
                Ok(response) => return Ok(response),
                Err(error) => {
                    let retry = error.retry
                        || active
                            .session
                            .connection
                            .close_reason()
                            .is_some_and(retry_connection);
                    let mut sessions = self.sessions.lock().await;
                    if sessions
                        .peek(authority)
                        .is_some_and(|current| Arc::ptr_eq(&current.session, &active.session))
                    {
                        sessions.pop(authority);
                    }
                    drop(sessions);
                    drop(active);
                    if retries == 0 || !retry {
                        return Err(error.cause);
                    }
                    retries -= 1;
                    (active, _) = self.sender(authority, open).await?;
                }
            }
        }
    }

    async fn sender<F>(
        &self,
        authority: &Authority,
        open: &impl Fn() -> F,
    ) -> Result<(Doh3Sender, bool), DnsError>
    where
        F: Future<Output = Result<(Endpoint, SocketAddr), DnsError>>,
    {
        let mut sessions = self.sessions.lock().await;
        if let Some(current) = sessions.get(authority)
            && current.session.connection.close_reason().is_none()
        {
            return Ok((current.clone(), true));
        }
        sessions.retain(|_, current| current.session.connection.close_reason().is_none());
        // The reference dials the original endpoint and TLS name even when the
        // redirect changes HTTP authority.
        let (endpoint, addr) = open().await?;
        let connection = endpoint
            .inner
            .connect_with(self.config.clone(), addr, &self.server_name)
            .map_err(doh3_error)?
            .await
            .map_err(doh3_error)?;
        let (mut driver, sender) = h3::client::new(Http3Connection::new(connection.clone()))
            .await
            .map_err(doh3_error)?;
        let mut tasks = JoinSet::new();
        tasks.spawn(async move {
            driver.wait_idle().await;
        });
        let active = Doh3Sender {
            sender,
            session: Arc::new(Doh3Session {
                connection,
                _endpoint: endpoint,
                _driver: tasks,
            }),
        };
        let evicted = sessions.push(authority.clone(), active.clone());
        drop(sessions);
        drop(evicted);
        Ok((active, false))
    }
}

struct ExchangeError {
    cause: DnsError,
    retry: bool,
}

impl From<StreamError> for ExchangeError {
    fn from(error: StreamError) -> Self {
        let retry = error.is_h3_no_error();
        Self {
            cause: doh3_error(error),
            retry,
        }
    }
}

impl From<DnsError> for ExchangeError {
    fn from(cause: DnsError) -> Self {
        Self {
            cause,
            retry: false,
        }
    }
}

async fn send_request(
    sender: &mut SendRequest<Http3OpenStreams, Bytes>,
    request: &DohRequest,
) -> Result<DohResponse, ExchangeError> {
    let mut request = request.to_http();
    *request.version_mut() = Version::HTTP_3;
    let mut stream = sender
        .send_request(request)
        .await
        .map_err(|error| ExchangeError {
            cause: doh3_error(error),
            retry: true,
        })?;
    stream.finish().await?;
    let response = loop {
        let response = stream.recv_response().await?;
        if !response.status().is_informational() {
            break response;
        }
    };
    if let Some(redirect) = redirect_location(response.status(), response.headers()) {
        return Ok(redirect);
    }
    if response.status() != StatusCode::OK {
        return Err(doh3_error(format!(
            "server returned HTTP {}",
            response.status().as_u16()
        ))
        .into());
    }
    let declared_size = response
        .headers()
        .get(header::CONTENT_LENGTH)
        .map(|value| {
            value
                .to_str()
                .ok()
                .and_then(|size| size.parse::<usize>().ok())
                .ok_or_else(|| doh3_error("invalid Content-Length"))
        })
        .transpose()?;
    let mut wire = Vec::new();
    while let Some(mut chunk) = stream.recv_data().await? {
        let size = chunk.remaining();
        if size > usize::from(u16::MAX) - wire.len() {
            return Err(doh3_error("DNS response exceeds 65535 bytes").into());
        }
        wire.extend_from_slice(&chunk.copy_to_bytes(size));
    }
    if declared_size.is_some_and(|size| size != wire.len()) {
        return Err(doh3_error("response body does not match Content-Length").into());
    }
    Ok(DohResponse::Answer(decode_doh_response(&wire)?))
}

fn doh3_error(error: impl Display) -> DnsError {
    DnsError::ResolveFailed(format!("DoH3: {error}"))
}
