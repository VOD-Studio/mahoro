//! DNS-over-HTTPS over TCP with HTTP/2 negotiation and connection reuse.

use std::collections::HashMap;
use std::future::Future;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use base64::{
    Engine,
    engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
};
use hickory_proto::op::Message;
use hickory_proto::serialize::binary::BinDecodable;
use http_body_util::{BodyExt, Empty, Limited};
use hyper::body::{Bytes, Incoming};
use hyper::client::conn::{http1, http2};
use hyper::{Request, Response, StatusCode, Uri, header};
use hyper_util::rt::{TokioExecutor, TokioIo};
use mahoro_tls::client::{TlsClient, TlsClientOptions};
use percent_encoding::percent_decode_str;
use tokio::task::JoinSet;
use url::Url;

use crate::quic_socket::TlsUpstream;
use crate::resolver::DnsError;
use crate::upstream::DnsStream;

pub(crate) const DNS_MEDIA_TYPE: &str = "application/dns-message";

pub(crate) struct DohRequest {
    uri: Uri,
    id: u16,
    authorization: Option<header::HeaderValue>,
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
pub(crate) struct DohTcpPool(Mutex<HashMap<TlsUpstream, Arc<DohTcpClient>>>);

impl DohTcpPool {
    pub async fn exchange<F>(
        &self,
        target: TlsUpstream,
        tls: &TlsClientOptions,
        timeout: Duration,
        request: &DohRequest,
        open: impl Fn() -> F,
    ) -> Result<Message, DnsError>
    where
        F: Future<Output = Result<Box<dyn DnsStream>, DnsError>>,
    {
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
        let response = tokio::time::timeout(timeout, client.exchange(request, &open))
            .await
            .map_err(|_| DnsError::ResolveFailed("DoH DNS query timed out".into()))??;
        Ok(request.restore_id(response))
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

    async fn exchange<F>(
        &self,
        request: &DohRequest,
        open: &impl Fn() -> F,
    ) -> Result<Message, DnsError>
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

pub(crate) async fn exchange_http1(
    stream: impl DnsStream + 'static,
    request: &DohRequest,
) -> Result<Message, DnsError> {
    let mut message = request.to_http().map(|()| Empty::<Bytes>::new());
    let authority = request.uri.authority().expect("DoH URI has an authority");
    let path = request.uri.path_and_query().expect("DoH URI has a path");
    *message.uri_mut() = Uri::from(path.clone());
    message.headers_mut().insert(
        header::HOST,
        header::HeaderValue::from_str(authority.as_str()).map_err(hyper_error)?,
    );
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
