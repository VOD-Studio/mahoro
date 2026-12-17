//! TLSMirror control requests and live cover handshake registrations.

use std::collections::HashSet;
use std::convert::Infallible;
use std::io;
use std::sync::{Arc, Mutex, OnceLock};

use bytes::Bytes;
use hkdf::Hkdf;
use http::header::{CONTENT_LENGTH, CONTENT_TYPE, X_CONTENT_TYPE_OPTIONS};
use http::{Method, Request, Response, StatusCode, Version};
use http_body_util::{BodyExt, Full};
use hyper::body::Incoming;
use hyper_util::rt::{TokioExecutor, TokioIo};
use sha2::Sha256;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::task::JoinSet;

use super::{HandshakeKeys, invalid};

#[cfg(test)]
mod tests;
mod wire;

#[derive(Clone, Copy)]
pub struct HandshakeRandoms {
    pub client: [u8; 32],
    pub server: [u8; 32],
}

impl HandshakeRandoms {
    fn request_key(self, primary_key: &[u8; 32]) -> [u8; 16] {
        HandshakeKeys::new(primary_key, &self.client, &self.server).enrollment_key()
    }
}

#[must_use]
pub fn server_identifier(primary_key: &[u8; 32]) -> [u8; 16] {
    let mut identifier = [0; 16];
    let hkdf = Hkdf::<Sha256>::from_prk(primary_key).expect("TLSMirror PRK length is fixed");
    hkdf.expand(
        b"v2ray-sv77RCEY-e8AhYsbD-BmFC7XRK:tlsmirror-secondary:connection-enrollment-server-identifier-av38NNGF-TJvRw7C3-p8KM8yKd",
        &mut identifier,
    )
    .expect("TLSMirror identifier is within the HKDF output limit");
    identifier
}

#[must_use]
pub fn server_host(identifier: &[u8; 16]) -> String {
    const BASE32HEX: &[u8; 32] = b"0123456789abcdefghijklmnopqrstuv";
    let mut host = String::new();
    for offset in (0..128).step_by(5) {
        let index = offset / 8;
        let next = identifier.get(index + 1).copied().unwrap_or_default();
        let window = u16::from_be_bytes([identifier[index], next]);
        host.push(char::from(
            BASE32HEX[usize::from((window >> (11 - offset % 8)) & 31)],
        ));
    }
    host.push_str(".tlsmirror-controlconnection.v2fly.arpa");
    host
}

/// Shares current registrations across listeners using the same primary key.
#[derive(Default)]
pub struct Registry(Mutex<HashSet<RegistrationKey>>);

type RegistrationKey = ([u8; 32], [u8; 16]);

impl Registry {
    pub fn shared() -> Arc<Self> {
        static REGISTRY: OnceLock<Arc<Registry>> = OnceLock::new();
        REGISTRY.get_or_init(Arc::default).clone()
    }

    pub(super) fn register(
        self: &Arc<Self>,
        key: &[u8; 32],
        randoms: HandshakeRandoms,
    ) -> Option<Registration> {
        let request_key = (*key, randoms.request_key(key));
        let inserted = self
            .0
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .insert(request_key);
        inserted.then(|| Registration {
            registry: self.clone(),
            request_key,
        })
    }

    fn contains(&self, key: &[u8; 32], randoms: HandshakeRandoms) -> bool {
        let request_key = (*key, randoms.request_key(key));
        self.0
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .contains(&request_key)
    }
}

pub(super) struct Registration {
    registry: Arc<Registry>,
    request_key: RegistrationKey,
}

impl Drop for Registration {
    fn drop(&mut self) {
        self.registry
            .0
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .remove(&self.request_key);
    }
}

/// Confirms the cover handshake over an already-open HTTP/2 control stream.
pub async fn verify(
    io: impl AsyncRead + AsyncWrite + Unpin + Send + 'static,
    identifier: &[u8; 16],
    randoms: HandshakeRandoms,
) -> io::Result<()> {
    verify_inner(Box::new(io), identifier, randoms).await
}

async fn verify_inner(
    io: Box<dyn crate::sing_mux::MuxStream>,
    identifier: &[u8; 16],
    randoms: HandshakeRandoms,
) -> io::Result<()> {
    let body = wire::request(identifier, randoms);
    let request = Request::builder()
        .method(Method::POST)
        .version(Version::HTTP_2)
        .uri(format!("http://{}/", server_host(identifier)))
        .header(CONTENT_LENGTH, body.len())
        .body(())
        .map_err(io::Error::other)?;
    let (client, connection) = h2::client::handshake(io).await.map_err(io::Error::other)?;
    let mut driver = JoinSet::new();
    driver.spawn(connection);
    let mut client = client.ready().await.map_err(io::Error::other)?;
    let (response, mut send) = client
        .send_request(request, false)
        .map_err(io::Error::other)?;
    send.send_data(body.into(), true)
        .map_err(io::Error::other)?;
    let response = response.await.map_err(io::Error::other)?;
    if response.status() != StatusCode::OK {
        return Err(io::Error::other(format!(
            "tlsmirror: unexpected enrollment response status {}",
            response.status().as_u16()
        )));
    }
    let mut body = response.into_body();
    let mut data = Vec::new();
    while let Some(chunk) = body.data().await {
        let chunk = chunk.map_err(io::Error::other)?;
        body.flow_control()
            .release_capacity(chunk.len())
            .map_err(io::Error::other)?;
        data.extend_from_slice(&chunk);
    }
    if !wire::response(&data)? {
        return Err(io::Error::other("tlsmirror: connection enrollment failed"));
    }
    Ok(())
}

/// Serves HTTP/2 confirmations for live carrier handshakes.
pub async fn serve(
    mut io: impl AsyncRead + AsyncWrite + Unpin + Send,
    registry: Arc<Registry>,
    key: [u8; 32],
) -> io::Result<()> {
    serve_inner(&mut io, registry, key).await
}

async fn serve_inner(
    io: &mut dyn crate::sing_mux::MuxStream,
    registry: Arc<Registry>,
    key: [u8; 32],
) -> io::Result<()> {
    let service = hyper::service::service_fn(move |request: Request<Incoming>| {
        let registry = registry.clone();
        async move {
            let (status, data) = match request.into_body().collect().await {
                Ok(body) => respond(&registry, &key, &body.to_bytes()),
                Err(error) => (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    format!("failed to read request body: {error}\n").into(),
                ),
            };
            let content_type = if status == StatusCode::OK {
                "application/octet-stream"
            } else {
                "text/plain; charset=utf-8"
            };
            let mut response = Response::builder()
                .status(status)
                .header(CONTENT_LENGTH, data.len())
                .header(CONTENT_TYPE, content_type);
            if status != StatusCode::OK {
                response = response.header(X_CONTENT_TYPE_OPTIONS, "nosniff");
            }
            let response = response
                .body(Full::new(data))
                .expect("enrollment response headers are valid");
            Ok::<_, Infallible>(response)
        }
    });
    hyper::server::conn::http2::Builder::new(TokioExecutor::new())
        .serve_connection(TokioIo::new(io), service)
        .await
        .map_err(io::Error::other)
}

fn respond(registry: &Registry, key: &[u8; 32], data: &[u8]) -> (StatusCode, Bytes) {
    let (client, server) = match wire::randoms(data) {
        Ok(randoms) => randoms,
        Err(error) => {
            return (
                StatusCode::BAD_REQUEST,
                format!("failed to unmarshal request: {error}\n").into(),
            );
        }
    };
    let (Ok(client), Ok(server)) = (client.try_into(), server.try_into()) else {
        return (
            StatusCode::INTERNAL_SERVER_ERROR,
            Bytes::from_static(b"failed to verify connection enrollment: tlsmirror: enrollment request is missing handshake random\n"),
        );
    };
    let body = if registry.contains(key, HandshakeRandoms { client, server }) {
        Bytes::from_static(&[8, 1])
    } else {
        Bytes::new()
    };
    (StatusCode::OK, body)
}
