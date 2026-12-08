//! DNS-over-HTTPS over TCP with HTTP/2 negotiation and connection reuse.

use std::collections::HashMap;
use std::future::Future;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use hickory_proto::op::Message;
use hickory_proto::serialize::binary::BinDecodable;
use http_body_util::{BodyExt, Empty, Limited};
use hyper::body::{Bytes, Incoming};
use hyper::client::conn::{http1, http2};
use hyper::{Request, Response, StatusCode, Uri, header};
use hyper_util::rt::{TokioExecutor, TokioIo};
use mahoro_tls::client::{TlsClient, TlsClientOptions};
use tokio::task::JoinSet;

use crate::quic_socket::TlsUpstream;
use crate::resolver::DnsError;
use crate::upstream::DnsStream;

pub(crate) const DNS_MEDIA_TYPE: &str = "application/dns-message";

#[derive(Debug, Default)]
pub(crate) struct DohTcpPool(Mutex<HashMap<TlsUpstream, Arc<DohTcpClient>>>);

impl DohTcpPool {
    pub async fn exchange<F>(
        &self,
        target: TlsUpstream,
        tls: &TlsClientOptions,
        timeout: Duration,
        path: &str,
        query: &[u8],
        open: impl Fn() -> F,
    ) -> Result<Message, DnsError>
    where
        F: Future<Output = Result<Box<dyn DnsStream>, DnsError>>,
    {
        let (uri, id) = query_uri(&target, path, query)?;
        let client = {
            let mut clients = self.0.lock().expect("DoH TCP client pool lock");
            if let Some(client) = clients.get(&target) {
                client.clone()
            } else {
                let client = Arc::new(DohTcpClient::new(&target, tls)?);
                clients.insert(target, client.clone());
                client
            }
        };
        let mut response = tokio::time::timeout(timeout, client.exchange(uri, &open))
            .await
            .map_err(|_| DnsError::ResolveFailed("DoH DNS query timed out".into()))??;
        response.metadata.id = id;
        Ok(response)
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
}

impl DohTcpClient {
    fn new(target: &TlsUpstream, tls: &TlsClientOptions) -> Result<Self, DnsError> {
        let mut tls = tls.clone();
        tls.alpn = vec!["h2".to_owned(), "http/1.1".to_owned()];
        tls.skip_cert_verify |= target.security.skip_cert_verify;
        let config = TlsClient::rustls_config(&tls, target.security.certificate_name.as_deref())
            .map_err(|error| DnsError::ResolveFailed(error.to_string()))?;
        Ok(Self {
            tls: TlsClient::from_rustls_config(config, tls.server_name),
            host: target.host.clone(),
            http2: tokio::sync::Mutex::new(None),
        })
    }

    async fn exchange<F>(&self, uri: Uri, open: &impl Fn() -> F) -> Result<Message, DnsError>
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
                return exchange_http1(tls, uri).await;
            }
            state = self.http2.lock().await;
            if let Some(session) = state.as_ref().filter(|session| !session.sender.is_closed()) {
                session.clone()
            } else {
                let (sender, connection) =
                    http2::handshake(TokioExecutor::new(), TokioIo::new(tls))
                        .await
                        .map_err(hyper_error)?;
                let mut tasks = JoinSet::new();
                tasks.spawn(async move {
                    let _ = connection.await;
                });
                let session = Arc::new(Http2Session {
                    sender,
                    _driver: tasks,
                });
                *state = Some(session.clone());
                session
            }
        };
        drop(state);

        let request = Request::get(uri)
            .header(header::ACCEPT, DNS_MEDIA_TYPE)
            .body(Empty::new())
            .map_err(hyper_error)?;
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

async fn exchange_http1(tls: impl DnsStream + 'static, uri: Uri) -> Result<Message, DnsError> {
    let request = Request::get(uri.path_and_query().expect("DoH URI has a path").as_str())
        .header(
            header::HOST,
            uri.authority().expect("DoH URI has an authority").as_str(),
        )
        .header(header::ACCEPT, DNS_MEDIA_TYPE)
        .header(header::CONNECTION, "close")
        .body(Empty::<Bytes>::new())
        .map_err(hyper_error)?;
    let (mut sender, connection) = http1::handshake(TokioIo::new(tls))
        .await
        .map_err(hyper_error)?;
    let mut tasks = JoinSet::new();
    tasks.spawn(connection);
    let response = sender.send_request(request).await.map_err(hyper_error)?;
    read_response(response).await
}

async fn read_response(response: Response<Incoming>) -> Result<Message, DnsError> {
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
    decode_doh_response(&wire)
}

pub(crate) fn query_uri(
    target: &TlsUpstream,
    path: &str,
    query: &[u8],
) -> Result<(Uri, u16), DnsError> {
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
        .scheme("https")
        .authority(authority)
        .path_and_query(format!("{path}?dns={encoded}"))
        .build()
        .map_err(hyper_error)?;
    Ok((uri, id))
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
