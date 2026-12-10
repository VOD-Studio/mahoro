use std::io;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use http::{HeaderValue, Request, Response, StatusCode, Uri, Version, header};
use http_body_util::{BodyExt, Empty};
use hyper_util::client::legacy::Client;
use hyper_util::rt::{TokioExecutor, TokioTimer};
use mahoro_common::metadata::{InboundType, Metadata, Network};
use mahoro_core::tunnel::Tunnel;
use mahoro_tls::client::{TlsClient, TlsClientOptions};
use mahoro_transport::hysteria2::{MasqueradeBody, MasqueradeHandler};
use tokio_rustls::TlsConnector;
use url::{Position, Url};

use crate::http::{forward::TunnelConnector, strip_hop_headers};

type UpstreamClient = Client<TunnelConnector, MasqueradeBody>;

pub fn reverse_masquerade(
    url: Url,
    current_tunnel: impl Fn() -> Arc<Tunnel> + Send + Sync + 'static,
) -> io::Result<MasqueradeHandler> {
    let target = Uri::builder()
        .scheme(url.scheme())
        .authority(&url[Position::BeforeHost..Position::AfterPort])
        .path_and_query("/")
        .build()
        .map_err(io::Error::other)?;
    let tls = TlsClient::rustls_config(
        &TlsClientOptions {
            alpn: vec!["h2".to_owned(), "http/1.1".to_owned()],
            skip_cert_verify: true,
            ..Default::default()
        },
        None,
    )
    .map_err(io::Error::other)?;
    let proxy = Arc::new(ReverseProxy {
        url,
        target,
        tls: TlsConnector::from(Arc::new(tls)),
        pool: Mutex::new(None),
    });
    Ok(Arc::new(move |request| {
        let proxy = proxy.clone();
        let tunnel = current_tunnel();
        Box::pin(async move { proxy.request(request, tunnel).await })
    }))
}

struct ReverseProxy {
    url: Url,
    target: Uri,
    tls: TlsConnector,
    pool: Mutex<Option<(Arc<Tunnel>, UpstreamClient)>>,
}

impl ReverseProxy {
    fn client(&self, tunnel: Arc<Tunnel>) -> UpstreamClient {
        let mut pool = self.pool.lock().expect("HTTP upstream pool lock");
        if let Some((current, client)) = pool.as_ref()
            && Arc::ptr_eq(current, &tunnel)
        {
            return client.clone();
        }
        let metadata = Metadata {
            network: Network::Tcp,
            inbound_type: InboundType::Inner,
            process: "mihomo".to_owned(),
            ..Default::default()
        };
        let client = Client::builder(TokioExecutor::new())
            .pool_timer(TokioTimer::new())
            .pool_idle_timeout(Duration::from_secs(90))
            .pool_max_idle_per_host(2)
            .build(TunnelConnector::fixed(
                tunnel.clone(),
                metadata,
                self.target.clone(),
                self.tls.clone(),
            ));
        *pool = Some((tunnel, client.clone()));
        client
    }

    async fn request(
        &self,
        mut request: Request<MasqueradeBody>,
        tunnel: Arc<Tunnel>,
    ) -> Response<MasqueradeBody> {
        let Some(authority) = request.uri().authority().cloned() else {
            return bad_gateway();
        };
        let host = HeaderValue::from_str(authority.as_str()).expect("valid HTTP authority");
        let path = upstream_path(&self.url, request.uri());
        let uri = Uri::builder()
            .scheme(self.url.scheme())
            // Hyper uses the URI authority for HTTP/2. The connector dials the configured URL.
            .authority(authority)
            .path_and_query(path)
            .build();
        let Ok(uri) = uri else { return bad_gateway() };
        *request.uri_mut() = uri;
        *request.version_mut() = Version::HTTP_11;
        let headers = request.headers_mut();
        let trailers = headers
            .get_all(header::TE)
            .iter()
            .filter_map(|value| value.to_str().ok())
            .flat_map(|value| value.split(','))
            .any(|value| value.trim().eq_ignore_ascii_case("trailers"));
        strip_hop_headers(headers);
        for name in [
            "forwarded",
            "x-forwarded-for",
            "x-forwarded-host",
            "x-forwarded-proto",
        ] {
            headers.remove(name);
        }
        if trailers {
            headers.insert(header::TE, HeaderValue::from_static("trailers"));
        }
        headers.insert(header::HOST, host);
        let Ok(mut reply) = self.client(tunnel).request(request).await else {
            return bad_gateway();
        };
        strip_hop_headers(reply.headers_mut());
        reply.map(|body| body.map_err(io::Error::other).boxed_unsync())
    }
}

fn upstream_path(base: &Url, request: &Uri) -> String {
    let path = request.path();
    let mut result = String::with_capacity(base.path().len() + path.len());
    result.push_str(base.path().strip_suffix('/').unwrap_or_else(|| base.path()));
    if !path.starts_with('/') {
        result.push('/');
    }
    result.push_str(path);
    let mut queries = base
        .query()
        .filter(|query| !query.is_empty())
        .into_iter()
        .chain(request.query().filter(|query| !query.is_empty()));
    if let Some(query) = queries.next() {
        result.push('?');
        result.push_str(query);
        if let Some(query) = queries.next() {
            result.push('&');
            result.push_str(query);
        }
    }
    result
}

fn bad_gateway() -> Response<MasqueradeBody> {
    let mut response = Response::new(Empty::new().map_err(|error| match error {}).boxed_unsync());
    *response.status_mut() = StatusCode::BAD_GATEWAY;
    response
}
