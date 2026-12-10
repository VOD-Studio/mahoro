use std::io;
use std::net::SocketAddr;
use std::task::{Context, Poll};
use std::time::Duration;

use bytes::Bytes;
use http::{HeaderValue, Method, Request, StatusCode, Uri, header};
use http_body_util::{BodyExt, Full, Limited};
use hyper_util::client::legacy::Client;
use hyper_util::rt::{TokioExecutor, TokioIo, TokioTimer};
use mahoro_dns::resolver::IpFamily;
use mahoro_net::dialer::DialOptions;
use mahoro_tls::client::TlsClient;
use percent_encoding::{AsciiSet, NON_ALPHANUMERIC, utf8_percent_encode};
use serde::Deserialize;
use serde_json::json;
use tower_service::Service;
use url::Url;

use super::{ClientKeyFiles, PunchMetadata, RealmConfig};
use crate::adapter::{BoxFuture, BoxedStream, DialContext, DirectIpPreference};
use crate::outbound::{http_connection::HttpConnection, resolve_target_addrs};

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

pub(super) async fn connect(
    config: &RealmConfig,
    context: &DialContext,
    options: &DialOptions,
    preference: DirectIpPreference,
    local: &[SocketAddr],
) -> io::Result<(Vec<SocketAddr>, PunchMetadata)> {
    let uri = format!(
        "{}/v1/{}/connect",
        config.server_url.trim_end_matches('/'),
        utf8_percent_encode(&config.id, REALM_ID_ESCAPE),
    );
    let first_uri = uri.parse::<Uri>().map_err(io::Error::other)?;
    let mut uri = first_uri.clone();
    let mut forward_token = true;
    let token = if config.token.is_empty() {
        None
    } else {
        let mut value =
            HeaderValue::from_str(&format!("Bearer {}", config.token)).map_err(io::Error::other)?;
        value.set_sensitive(true);
        Some(value)
    };
    let metadata = PunchMetadata::random();
    let payload = Bytes::from(
        json!({
            "addresses": local,
            "nonce": hex::encode(metadata.nonce),
            "obfs": hex::encode(metadata.key),
        })
        .to_string(),
    );
    let mut tls = ClientKeyFiles::tls_options(&config.tls, config.client_files.as_ref())
        .await?
        .into_owned();
    tls.custom_ca_pems
        .extend_from_slice(context.custom_trust_certificates());
    let client: Client<Connector, Full<Bytes>> = Client::builder(TokioExecutor::new())
        .pool_timer(TokioTimer::new())
        .pool_idle_timeout(Duration::from_secs(90))
        .build(Connector {
            dial: context.without_brutal_socket().into_owned(),
            options: options.clone(),
            preference,
            tls: TlsClient::new(&tls).map_err(io::Error::other)?,
        });
    let mut method = Method::POST;
    for _ in 0..10 {
        let mut request = Request::builder().method(method.clone()).uri(uri.clone());
        let body = if method == Method::POST {
            request = request.header(header::CONTENT_TYPE, "application/json");
            payload.clone()
        } else {
            Bytes::new()
        };
        if let Some(token) = token.as_ref()
            && forward_token
        {
            request = request.header(header::AUTHORIZATION, token);
        }
        let response = client
            .request(request.body(Full::new(body)).map_err(io::Error::other)?)
            .await
            .map_err(io::Error::other)?;
        let status = response.status();
        if follows_redirect(status)
            && let Some(location) = response.headers().get(header::LOCATION)
        {
            let current = Url::parse(&uri.to_string()).map_err(io::Error::other)?;
            let target = current
                .join(location.to_str().map_err(io::Error::other)?)
                .map_err(io::Error::other)?;
            uri = target.as_str().parse().map_err(io::Error::other)?;
            forward_token &= may_forward_auth(&first_uri, &uri);
            if matches!(
                status,
                StatusCode::MOVED_PERMANENTLY | StatusCode::FOUND | StatusCode::SEE_OTHER
            ) {
                method = Method::GET;
            }
            continue;
        }
        let bytes = Limited::new(response.into_body(), MAX_BODY).collect().await;
        if !status.is_success() {
            let reply = bytes
                .ok()
                .and_then(|body| serde_json::from_slice::<ErrorReply>(&body.to_bytes()).ok())
                .unwrap_or_default();
            let mut error = format!("control {}/{}", status.as_u16(), reply.error);
            if !reply.message.is_empty() {
                error.push_str(": ");
                error.push_str(&reply.message);
            }
            return Err(io::Error::other(error));
        }
        let bytes = bytes.map_err(io::Error::other)?.to_bytes();
        let reply: ConnectReply = serde_json::Deserializer::from_slice(&bytes)
            .into_iter()
            .next()
            .ok_or(io::ErrorKind::UnexpectedEof)?
            .map_err(io::Error::other)?;
        let nonce = decode::<16>("nonce", &reply.nonce)?;
        let key = decode::<32>("obfs", &reply.obfs)?;
        return Ok((reply.addresses, PunchMetadata { nonce, key }));
    }
    Err(io::Error::other("stopped after 10 redirects"))
}

fn decode<const N: usize>(name: &str, field: &str) -> io::Result<[u8; N]> {
    let bytes =
        hex::decode(field).map_err(|error| io::Error::other(format!("decode {name}: {error}")))?;
    bytes.try_into().map_err(|bytes: Vec<u8>| {
        io::Error::other(format!("invalid {name} length: {}", bytes.len()))
    })
}

fn follows_redirect(status: StatusCode) -> bool {
    matches!(
        status,
        StatusCode::MOVED_PERMANENTLY
            | StatusCode::FOUND
            | StatusCode::SEE_OTHER
            | StatusCode::TEMPORARY_REDIRECT
            | StatusCode::PERMANENT_REDIRECT
    )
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

#[derive(Deserialize)]
struct ConnectReply {
    #[serde(default)]
    addresses: Vec<SocketAddr>,
    #[serde(default)]
    nonce: String,
    #[serde(default)]
    obfs: String,
}

#[derive(Default, Deserialize)]
#[serde(default)]
struct ErrorReply {
    error: String,
    message: String,
}

#[derive(Clone)]
struct Connector {
    dial: DialContext,
    options: DialOptions,
    preference: DirectIpPreference,
    tls: TlsClient,
}

impl Service<Uri> for Connector {
    type Response = TokioIo<HttpConnection>;
    type Error = io::Error;
    type Future = BoxFuture<'static, io::Result<Self::Response>>;

    fn poll_ready(&mut self, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn call(&mut self, uri: Uri) -> Self::Future {
        let connector = self.clone();
        Box::pin(async move { connector.open(uri).await })
    }
}

impl Connector {
    async fn open(&self, uri: Uri) -> io::Result<TokioIo<HttpConnection>> {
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
        let tcp: BoxedStream = match self.dial.dial_via_proxy(host, port).await? {
            Some(stream) => stream,
            None => {
                let mut addresses =
                    resolve_target_addrs(host, None, port, self.dial.resolver.proxy_server())
                        .await?;
                if let Some(family) = self.preference.only()
                    && host.parse::<std::net::IpAddr>().is_err()
                {
                    addresses.retain(|address| address.is_ipv4() == (family == IpFamily::V4));
                }
                let stream = if let Some(prefer) = self.preference.preferred() {
                    self.dial
                        .dialer
                        .dial_tcp_preferred(&addresses, prefer == IpFamily::V6, Some(&self.options))
                        .await?
                } else {
                    self.dial
                        .dialer
                        .dial_tcp_dual_stack(&addresses, Some(&self.options))
                        .await?
                };
                Box::new(stream)
            }
        };
        let (stream, h2): (BoxedStream, bool) = if secure {
            let tls = tokio::time::timeout(Duration::from_secs(10), self.tls.connect(tcp, host))
                .await?
                .map_err(io::Error::other)?;
            let h2 = tls.get_ref().1.alpn_protocol() == Some(b"h2");
            (Box::new(tls), h2)
        } else {
            (tcp, false)
        };
        Ok(TokioIo::new(HttpConnection { stream, h2 }))
    }
}
