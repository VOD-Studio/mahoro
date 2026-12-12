use std::convert::Infallible;
use std::io;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use http_body_util::{BodyExt, Full};
use hyper::body::Incoming;
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper::{Request, Response};
use hyper_util::rt::TokioIo;
use mahoro_transport::grpc;
use mahoro_transport::sing_mux::MuxStream;
use mahoro_transport::xhttp::{self, ResponseBody};
use tokio::io::AsyncWriteExt;
use tokio::time::timeout;

use super::{CurrentTunnel, VlessService};
use crate::brutal::Carrier;
use crate::web_upgrade::{self, Pattern, PendingUpgrade};
use crate::{PrefixedStream, ProxyConnection, ProxyHttpOptions, ProxyRoute};

#[derive(Clone)]
struct SharedHttp {
    listener: Arc<VlessService>,
    current_tunnel: CurrentTunnel,
    connection: ProxyConnection,
    name: Arc<str>,
    rule: Arc<str>,
    proxy: Arc<str>,
    websocket: Option<Arc<Pattern>>,
    grpc: Option<Arc<str>>,
}

impl SharedHttp {
    async fn handle(mut self, stream: impl MuxStream, carrier: Option<Carrier>) -> io::Result<()> {
        if let Some(carrier) = carrier {
            self.connection.brutal = carrier;
        }
        self.listener
            .handle_tcp_current(
                stream,
                self.connection,
                ProxyRoute {
                    name: &self.name,
                    rule: &self.rule,
                    proxy: &self.proxy,
                },
                self.current_tunnel.as_ref(),
                self.current_tunnel.clone(),
            )
            .await
    }

    async fn respond(
        &self,
        server: &xhttp::Server,
        request: Request<Incoming>,
        upgrade: Option<&Mutex<Option<PendingUpgrade>>>,
    ) -> Response<ResponseBody> {
        if server.handles_path(request.uri().path()) {
            return server
                .handle_request(request, &|stream| {
                    let service = self.clone();
                    async move {
                        let _ = service.handle(stream, Some(Carrier::vless_xhttp())).await;
                    }
                })
                .await;
        }
        if let Some(path) = &self.grpc
            && grpc::matches_request(&request, path)
        {
            let service = self.clone();
            return grpc::handle_http_request(request, |stream| async move {
                let _ = service.handle(stream, Some(Carrier::vless_grpc())).await;
            });
        }
        let response = match (&self.websocket, upgrade) {
            (Some(route), Some(pending)) => web_upgrade::respond_http1(&request, route, pending),
            (Some(route), None) => web_upgrade::respond_http2(&request, route).map(Full::new),
            (None, _) => web_upgrade::not_found().map(Full::new),
        };
        response.map(|body| body.map_err(|never| match never {}).boxed_unsync())
    }
}

pub(super) async fn serve(
    listener: Arc<VlessService>,
    server: &xhttp::Server,
    mut stream: impl MuxStream + 'static,
    connection: ProxyConnection,
    route: ProxyRoute<'_>,
    current_tunnel: CurrentTunnel,
    options: ProxyHttpOptions<'_>,
) -> io::Result<()> {
    let websocket = (!options.websocket_path.is_empty())
        .then(|| Pattern::parse(options.websocket_path).map(Arc::new))
        .transpose()?;
    let grpc = (!options.grpc_service.is_empty())
        .then(|| Arc::from(grpc::service_path(options.grpc_service)));
    let http2_alpn = connection.http2_alpn;
    let service = SharedHttp {
        listener,
        current_tunnel,
        connection,
        name: Arc::from(route.name),
        rule: Arc::from(route.rule),
        proxy: Arc::from(route.proxy),
        websocket,
        grpc,
    };
    let (http2, prefix) = if http2_alpn {
        (true, Vec::new())
    } else {
        timeout(Duration::from_secs(30), grpc::peek_http2(&mut stream)).await??
    };
    let io = TokioIo::new(PrefixedStream::new(prefix, stream));
    if http2 {
        let server = server.clone();
        return server
            .http2_builder(http2_alpn)
            .serve_connection(io, service_fn(move |request| {
                let (server, service) = (server.clone(), service.clone());
                async move { Ok::<_, Infallible>(service.respond(&server, request, None).await) }
            }))
            .await
            .map_err(io::Error::other);
    }
    // Request routing happens before hijacking, including when the request omits Upgrade.
    let pending = Mutex::new(None);
    let http1::Parts { io, read_buf, .. } = server
        .http1_builder()
        .serve_connection(
            io,
            service_fn(|request| async {
                Ok::<_, Infallible>(service.respond(server, request, Some(&pending)).await)
            }),
        )
        .without_shutdown()
        .await
        .map_err(io::Error::other)?;
    let mut stream = io.into_inner();
    let Some(pending) = pending.into_inner().unwrap() else {
        return stream.shutdown().await;
    };
    let mut upgrade = web_upgrade::upgraded(stream, read_buf, pending);
    let result = service.handle(&mut upgrade, None).await;
    upgrade.finish().await;
    result
}
