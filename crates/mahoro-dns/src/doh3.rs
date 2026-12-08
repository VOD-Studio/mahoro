//! DNS-over-HTTPS using a persistent HTTP/3 connection per upstream.

use std::collections::HashMap;
use std::fmt::{self, Display};
use std::future::Future;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use h3::client::SendRequest;
use h3::error::StreamError;
use h3_quinn::OpenStreams;
use hickory_proto::op::Message;
use hickory_proto::serialize::binary::BinDecodable;
use hyper::body::{Buf, Bytes};
use hyper::{Request, StatusCode, Uri, Version, header};
use mahoro_tls::client::TlsClientOptions;
use quinn::{ClientConfig, Connection, Endpoint};
use tokio::task::JoinSet;

use crate::quic_socket::{QuicTarget, retry_connection};
use crate::resolver::DnsError;

#[derive(Default)]
pub(crate) struct Doh3Pool(Mutex<HashMap<(QuicTarget, bool), Arc<Doh3Client>>>);

impl fmt::Debug for Doh3Pool {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Doh3Pool").finish_non_exhaustive()
    }
}

impl Doh3Pool {
    pub fn client(
        &self,
        target: QuicTarget,
        tls: &TlsClientOptions,
        prefer_h3: bool,
    ) -> Result<Arc<Doh3Client>, DnsError> {
        let mut clients = self.0.lock().expect("DoH3 client pool lock");
        let key = (target, prefer_h3);
        if let Some(client) = clients.get(&key) {
            return Ok(client.clone());
        }
        let client = Arc::new(Doh3Client::new(&key.0, tls)?);
        clients.insert(key, client.clone());
        Ok(client)
    }
}

fn query_uri(target: &QuicTarget, path: &str, query: &[u8]) -> Result<(Uri, u16), DnsError> {
    if !(12..=usize::from(u16::MAX)).contains(&query.len()) {
        return Err(doh3_error("invalid query size"));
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
        .scheme("https")
        .authority(authority)
        .path_and_query(format!("{path}?dns={encoded}"))
        .build()
        .map_err(doh3_error)?;
    Ok((uri, id))
}

pub(crate) struct Doh3Client {
    config: ClientConfig,
    server_name: String,
    session: tokio::sync::Mutex<Option<Doh3Session>>,
    target: QuicTarget,
    prefer_h3: tokio::sync::Mutex<Option<bool>>,
}

struct Doh3Session {
    connection: Connection,
    sender: SendRequest<OpenStreams, Bytes>,
    _endpoint: Endpoint,
    _driver: JoinSet<()>,
}

impl Drop for Doh3Session {
    fn drop(&mut self) {
        self.connection.close(0x100u16.into(), b"");
    }
}

impl Doh3Client {
    fn new(target: &QuicTarget, tls: &TlsClientOptions) -> Result<Self, DnsError> {
        Ok(Self {
            config: target.client_config("h3", tls, quinn::TransportConfig::default())?,
            server_name: target.server_name(tls).to_owned(),
            session: tokio::sync::Mutex::new(None),
            target: target.clone(),
            prefer_h3: tokio::sync::Mutex::new(None),
        })
    }

    pub async fn exchange<F>(
        &self,
        timeout: Duration,
        path: &str,
        query: &[u8],
        open: impl Fn() -> F,
    ) -> Result<Message, DnsError>
    where
        F: Future<Output = Result<(Endpoint, SocketAddr), DnsError>>,
    {
        let (uri, id) = query_uri(&self.target, path, query)?;
        let mut response = tokio::time::timeout(timeout, self.exchange_uri(uri, &open))
            .await
            .map_err(|_| doh3_error("query timed out"))??;
        response.metadata.id = id;
        Ok(response)
    }

    pub async fn prefer_http3<F>(
        &self,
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
            quic = self.sender(open) => quic.is_ok(),
            tls = tcp_probe => tls.is_err(),
        };
        *preferred = Some(preference);
        preference
    }

    pub async fn reset_preference(&self) {
        *self.prefer_h3.lock().await = None;
    }

    async fn exchange_uri<F>(&self, uri: Uri, open: &impl Fn() -> F) -> Result<Message, DnsError>
    where
        F: Future<Output = Result<(Endpoint, SocketAddr), DnsError>>,
    {
        let (mut sender, mut connection, reused) = self.sender(open).await?;
        let mut retries = if reused { 2 } else { 0 };
        loop {
            match send_request(&mut sender, uri.clone()).await {
                Ok(response) => return Ok(response),
                Err(error) => {
                    let retry =
                        error.retry || connection.close_reason().is_some_and(retry_connection);
                    let mut session = self.session.lock().await;
                    if session.as_ref().is_some_and(|current| {
                        current.connection.stable_id() == connection.stable_id()
                    }) {
                        *session = None;
                    }
                    drop(session);
                    if retries == 0 || !retry {
                        return Err(error.cause);
                    }
                    retries -= 1;
                    (sender, connection, _) = self.sender(open).await?;
                }
            }
        }
    }

    async fn sender<F>(
        &self,
        open: &impl Fn() -> F,
    ) -> Result<(SendRequest<OpenStreams, Bytes>, Connection, bool), DnsError>
    where
        F: Future<Output = Result<(Endpoint, SocketAddr), DnsError>>,
    {
        let mut session = self.session.lock().await;
        if let Some(current) = session.as_ref()
            && current.connection.close_reason().is_none()
        {
            return Ok((current.sender.clone(), current.connection.clone(), true));
        }
        let (endpoint, addr) = open().await?;
        let connection = endpoint
            .connect_with(self.config.clone(), addr, &self.server_name)
            .map_err(doh3_error)?
            .await
            .map_err(doh3_error)?;
        let (mut driver, sender) = h3::client::new(h3_quinn::Connection::new(connection.clone()))
            .await
            .map_err(doh3_error)?;
        let mut tasks = JoinSet::new();
        tasks.spawn(async move {
            driver.wait_idle().await;
        });
        *session = Some(Doh3Session {
            connection: connection.clone(),
            sender: sender.clone(),
            _endpoint: endpoint,
            _driver: tasks,
        });
        Ok((sender, connection, false))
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
    sender: &mut SendRequest<OpenStreams, Bytes>,
    uri: Uri,
) -> Result<Message, ExchangeError> {
    let request = Request::get(uri)
        .version(Version::HTTP_3)
        .header(header::ACCEPT, "application/dns-message")
        .body(())
        .map_err(doh3_error)?;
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
    let answer = Message::from_bytes(&wire).map_err(doh3_error)?;
    if answer.metadata.id != 0 {
        return Err(doh3_error("unmatched DNS transaction ID").into());
    }
    Ok(answer)
}

fn doh3_error(error: impl Display) -> DnsError {
    DnsError::ResolveFailed(format!("DoH3: {error}"))
}
