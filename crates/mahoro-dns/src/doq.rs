//! DNS over dedicated QUIC connections (RFC 9250).

use std::collections::HashMap;
use std::fmt::Display;
use std::future::Future;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use hickory_proto::op::Message;
use hickory_proto::serialize::binary::BinDecodable;
use mahoro_net::dialer::Dialer;
use mahoro_tls::client::{TlsClient, TlsClientOptions};
use quinn::crypto::rustls::QuicClientConfig;
use quinn::{ClientConfig, Connection, ConnectionError, Endpoint, EndpointConfig, TokioRuntime};
use tokio::io::AsyncReadExt;

use crate::resolver::DnsError;

#[derive(Debug, Clone, Hash, PartialEq, Eq)]
pub(crate) struct DoqTarget {
    pub host: String,
    pub port: u16,
    pub security: DoqSecurity,
}

#[derive(Debug, Clone, Default, Hash, PartialEq, Eq)]
pub(crate) struct DoqSecurity {
    pub skip_cert_verify: bool,
    pub certificate_name: Option<String>,
}

#[derive(Debug, Default)]
pub(crate) struct DoqPool(Mutex<HashMap<DoqTarget, Arc<DoqClient>>>);

impl DoqPool {
    /// Opens a connection only on a cache miss, then multiplexes queries on distinct streams.
    pub async fn exchange<F>(
        &self,
        target: DoqTarget,
        tls: &TlsClientOptions,
        timeout: Duration,
        query: &[u8],
        open: impl Fn() -> F,
    ) -> Result<Message, DnsError>
    where
        F: Future<Output = Result<(Endpoint, SocketAddr), DnsError>> + Send,
    {
        let client = {
            let mut clients = self.0.lock().expect("DoQ client pool lock");
            if let Some(client) = clients.get(&target) {
                client.clone()
            } else {
                let client = Arc::new(DoqClient::new(&target, tls)?);
                clients.insert(target, client.clone());
                client
            }
        };
        tokio::time::timeout(timeout, client.exchange(query, &open))
            .await
            .map_err(|_| dns_failure("query timed out"))?
    }
}

#[derive(Debug)]
struct DoqClient {
    config: ClientConfig,
    server_name: String,
    session: tokio::sync::Mutex<Option<DoqSession>>,
}

#[derive(Debug)]
struct DoqSession {
    connection: Connection,
    _endpoint: Endpoint,
}

impl Drop for DoqSession {
    fn drop(&mut self) {
        self.connection.close(0u8.into(), b"");
    }
}

impl DoqClient {
    fn new(target: &DoqTarget, tls: &TlsClientOptions) -> Result<Self, DnsError> {
        let mut tls = tls.clone();
        tls.alpn = vec!["doq".to_owned()];
        tls.skip_cert_verify |= target.security.skip_cert_verify;
        let crypto = TlsClient::rustls_config(&tls, target.security.certificate_name.as_deref())
            .map_err(dns_failure)?;
        let crypto = QuicClientConfig::try_from(crypto).map_err(dns_failure)?;
        let mut config = ClientConfig::new(Arc::new(crypto));
        let mut transport = quinn::TransportConfig::default();
        transport
            .keep_alive_interval(Some(Duration::from_secs(20)))
            .max_concurrent_bidi_streams(0u8.into())
            .max_concurrent_uni_streams(0u8.into());
        config.transport_config(Arc::new(transport));
        Ok(Self {
            config,
            server_name: tls
                .server_name
                .filter(|name| !name.is_empty())
                .unwrap_or_else(|| target.host.clone()),
            session: tokio::sync::Mutex::new(None),
        })
    }

    async fn exchange<F>(&self, query: &[u8], open: &impl Fn() -> F) -> Result<Message, DnsError>
    where
        F: Future<Output = Result<(Endpoint, SocketAddr), DnsError>>,
    {
        let size = u16::try_from(query.len())
            .ok()
            .filter(|&size| size >= 12)
            .ok_or_else(|| DnsError::Proto("invalid DoQ query size".into()))?;
        let id = u16::from_be_bytes([query[0], query[1]]);
        let mut frame = Vec::with_capacity(usize::from(size) + 2);
        frame.extend_from_slice(&size.to_be_bytes());
        frame.extend_from_slice(&[0, 0]);
        frame.extend_from_slice(&query[2..]);

        let (mut connection, reused) = self.connection(open).await?;
        let mut retries = if reused { 2 } else { 0 };
        loop {
            let mut response = match exchange_stream(&connection, &frame).await {
                Ok(response) => response,
                Err(error) => {
                    let reason = connection.close_reason();
                    self.invalidate(&connection).await;
                    if retries == 0 || !reason.is_some_and(retry_connection) {
                        return Err(error);
                    }
                    retries -= 1;
                    connection = self.connection(open).await?.0;
                    continue;
                }
            };
            response.metadata.id = id;
            return Ok(response);
        }
    }

    async fn connection<F>(&self, open: &impl Fn() -> F) -> Result<(Connection, bool), DnsError>
    where
        F: Future<Output = Result<(Endpoint, SocketAddr), DnsError>>,
    {
        let mut session = self.session.lock().await;
        if let Some(current) = session.as_ref()
            && current.connection.close_reason().is_none()
        {
            return Ok((current.connection.clone(), true));
        }
        let (endpoint, addr) = open().await?;
        let connection = endpoint
            .connect_with(self.config.clone(), addr, &self.server_name)
            .map_err(dns_failure)?
            .await
            .map_err(dns_failure)?;
        *session = Some(DoqSession {
            connection: connection.clone(),
            _endpoint: endpoint,
        });
        Ok((connection, false))
    }

    async fn invalidate(&self, connection: &Connection) {
        let mut session = self.session.lock().await;
        if session
            .as_ref()
            .is_some_and(|current| current.connection.stable_id() == connection.stable_id())
        {
            connection.close(1u8.into(), b"");
            *session = None;
        }
    }
}

async fn exchange_stream(connection: &Connection, frame: &[u8]) -> Result<Message, DnsError> {
    let (mut send, mut recv) = connection.open_bi().await.map_err(dns_failure)?;
    send.write_all(frame).await.map_err(dns_failure)?;
    send.finish().map_err(dns_failure)?;
    let size = recv.read_u16().await.map_err(dns_failure)?;
    let mut response = vec![0; usize::from(size)];
    recv.read_exact(&mut response).await.map_err(dns_failure)?;
    Message::from_bytes(&response).map_err(dns_failure)
}

fn retry_connection(error: ConnectionError) -> bool {
    match error {
        ConnectionError::TimedOut | ConnectionError::Reset | ConnectionError::LocallyClosed => true,
        ConnectionError::ApplicationClosed(close) => close.error_code.into_inner() == 0,
        ConnectionError::ConnectionClosed(close) => {
            close.error_code == quinn::TransportErrorCode::NO_ERROR
        }
        ConnectionError::TransportError(error) => error.code == quinn::TransportErrorCode::NO_ERROR,
        _ => false,
    }
}

pub(crate) fn direct_endpoint(dialer: &Dialer, addr: SocketAddr) -> Result<Endpoint, DnsError> {
    let bind = match addr {
        SocketAddr::V4(_) => SocketAddr::from((Ipv4Addr::UNSPECIFIED, 0)),
        SocketAddr::V6(_) => SocketAddr::from((Ipv6Addr::UNSPECIFIED, 0)),
    };
    let socket = dialer.bind_udp(bind, None)?.into_std()?;
    Ok(Endpoint::new(
        EndpointConfig::default(),
        None,
        socket,
        Arc::new(TokioRuntime),
    )?)
}

fn dns_failure(error: impl Display) -> DnsError {
    DnsError::ResolveFailed(format!("DoQ: {error}"))
}
