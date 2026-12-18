//! DNS over dedicated QUIC connections (RFC 9250).

use std::collections::HashMap;
use std::fmt::Display;
use std::future::Future;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use crate::quic_socket::Endpoint;
use hickory_proto::op::Message;
use hickory_proto::serialize::binary::BinDecodable;
use mahoro_tls::client::TlsClientOptions;
use quinn_jls::{ClientConfig, Connection};
use tokio::io::AsyncReadExt;

use crate::quic_socket::{TlsUpstream, retry_connection};
use crate::resolver::DnsError;

#[derive(Debug, Default)]
pub(crate) struct DoqPool(Mutex<HashMap<TlsUpstream, Arc<DoqClient>>>);

impl DoqPool {
    pub(crate) fn reset(&self) {
        let clients = std::mem::take(&mut *self.0.lock().expect("DoQ client pool lock"));
        drop(clients);
    }

    /// Opens a connection only on a cache miss, then multiplexes queries on distinct streams.
    pub async fn exchange<F>(
        &self,
        target: TlsUpstream,
        tls: &TlsClientOptions,
        timeout: Duration,
        query: &[u8],
        open: impl Fn() -> F,
    ) -> Result<Message, DnsError>
    where
        F: Future<Output = Result<(Endpoint, SocketAddr), DnsError>> + Send,
    {
        let client = self.client(target, tls)?;
        tokio::time::timeout(timeout, client.exchange(query, &open))
            .await
            .map_err(|_| dns_failure("query timed out"))?
    }

    fn client(
        &self,
        target: TlsUpstream,
        tls: &TlsClientOptions,
    ) -> Result<Arc<DoqClient>, DnsError> {
        #[cfg(feature = "embed")]
        if crate::resolver::request::isolated() {
            return DoqClient::new(&target, tls).map(Arc::new);
        }
        let mut clients = self.0.lock().expect("DoQ client pool lock");
        if let Some(client) = clients.get(&target) {
            return Ok(client.clone());
        }
        let client = Arc::new(DoqClient::new(&target, tls)?);
        clients.insert(target, client.clone());
        Ok(client)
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

struct CancelExchange<'a>(Option<&'a Connection>);

impl Drop for CancelExchange<'_> {
    fn drop(&mut self) {
        if let Some(connection) = self.0 {
            // Mihomo expires the active stream and closes its cached carrier when
            // cancellation interrupts the exchange. The pool will redial next time.
            connection.close(1u8.into(), b"");
        }
    }
}

impl DoqClient {
    fn new(target: &TlsUpstream, tls: &TlsClientOptions) -> Result<Self, DnsError> {
        let mut transport = quinn_jls::TransportConfig::default();
        transport
            .max_concurrent_bidi_streams(0u8.into())
            .max_concurrent_uni_streams(0u8.into());
        Ok(Self {
            config: target.client_config("doq", tls, transport)?,
            server_name: target.server_name(tls).to_owned(),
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
            let result = {
                // 业务查询可与其他调用者共用载体。取消只释放本次流。
                let mut cancel =
                    CancelExchange((!crate::resolver::scoped_request()).then_some(&connection));
                let result = exchange_stream(&connection, &frame).await;
                cancel.0 = None;
                result
            };
            let mut response = match result {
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
            .inner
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

fn dns_failure(error: impl Display) -> DnsError {
    DnsError::ResolveFailed(format!("DoQ: {error}"))
}
