//! TrustTunnel request handling shared by the HTTP carriers.

mod h3;

pub use h3::serve_h3;

use std::future::{Future, poll_fn};
use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::time::{Duration, SystemTime};

use base64::{Engine, engine::general_purpose::STANDARD};
use http::header::{CONTENT_LENGTH, DATE, PROXY_AUTHORIZATION};
use http::{HeaderValue, Method, Request, Response, StatusCode, Version};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader};
use tokio::task::JoinSet;
use tokio::time::{Instant, sleep, timeout};

use crate::h2stream::Http2Stream;
use crate::sing_mux::MuxStream;
use crate::sudoku::raw::PrefixedIo;

use super::IcmpStream;
use super::http1::{self, Body, BodyStream, ResponseBody};

pub enum Target {
    Tcp(String),
    Udp,
}

pub type Relay<'a> = Pin<Box<dyn Future<Output = io::Result<()>> + Send + 'a>>;

/// Selects the local user and forwards an authenticated stream.
pub trait Handler: Send + Sync + 'static {
    fn verify_user(&self, username: &[u8], password: &[u8]) -> Option<String>;

    fn relay<'a>(
        &'a self,
        target: Target,
        user: String,
        stream: &'a mut dyn MuxStream,
    ) -> Relay<'a>;

    fn icmp_handler(&self) -> Option<&dyn IcmpHandler> {
        None
    }
}

/// Handles framed ping requests on an authenticated TrustTunnel stream.
pub trait IcmpHandler: Send + Sync {
    fn relay_icmp<'a>(
        &'a self,
        user: String,
        stream: IcmpStream<&'a mut dyn MuxStream>,
    ) -> Relay<'a>;
}

enum Dispatch<'a> {
    Reply {
        status: StatusCode,
        flush: bool,
    },
    Relay {
        target: Target,
        user: String,
    },
    Icmp {
        handler: &'a dyn IcmpHandler,
        user: String,
    },
}

impl Dispatch<'_> {
    fn status(&self) -> StatusCode {
        match self {
            Self::Reply { status, .. } => *status,
            Self::Relay { .. } | Self::Icmp { .. } => StatusCode::OK,
        }
    }

    async fn relay(self, handler: &dyn Handler, stream: &mut dyn MuxStream) {
        let result = match self {
            Self::Reply { .. } => return,
            Self::Relay { target, user } => handler.relay(target, user, stream),
            Self::Icmp { handler, user } => handler.relay_icmp(user, IcmpStream::new(stream)),
        };
        let _ = result.await;
    }
}

fn dispatch<'a>(
    handler: &'a dyn Handler,
    method: &Method,
    authority: &str,
    authorization: Option<&HeaderValue>,
) -> Dispatch<'a> {
    let user = authorization
        .and_then(|value| value.as_bytes().split_at_checked(6))
        .filter(|(scheme, _)| scheme.eq_ignore_ascii_case(b"Basic "))
        .and_then(|(_, token)| STANDARD.decode(token).ok())
        .and_then(|credentials| {
            let separator = credentials.iter().position(|&byte| byte == b':')?;
            handler.verify_user(&credentials[..separator], &credentials[separator + 1..])
        });
    let Some(user) = user else {
        return Dispatch::Reply {
            status: StatusCode::PROXY_AUTHENTICATION_REQUIRED,
            flush: false,
        };
    };
    if method != Method::CONNECT {
        return Dispatch::Reply {
            status: StatusCode::METHOD_NOT_ALLOWED,
            flush: false,
        };
    }
    let target = match authority {
        "_check" => {
            return Dispatch::Reply {
                status: StatusCode::OK,
                flush: true,
            };
        }
        "_icmp" => {
            return match handler.icmp_handler() {
                Some(handler) => Dispatch::Icmp { handler, user },
                None => Dispatch::Reply {
                    status: StatusCode::NOT_IMPLEMENTED,
                    flush: true,
                },
            };
        }
        "_udp2" => Target::Udp,
        authority => Target::Tcp(authority.to_owned()),
    };
    Dispatch::Relay { target, user }
}

const IDLE_TIMEOUT: Duration = Duration::from_secs(30);
const HTTP2_PREFACE: &[u8] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";
const HTTP1_DRAIN_LIMIT: u64 = 256 * 1024;

pub async fn serve(
    io: impl AsyncRead + AsyncWrite + Unpin + Send + 'static,
    handler: Arc<impl Handler>,
) -> io::Result<()> {
    serve_until(io, handler, std::future::pending()).await
}

/// Stop accepting requests on shutdown and allow active CONNECT streams to finish.
pub async fn serve_until(
    io: impl AsyncRead + AsyncWrite + Unpin + Send + 'static,
    handler: Arc<impl Handler>,
    shutdown: impl Future<Output = ()> + Send,
) -> io::Result<()> {
    let handler: Arc<dyn Handler> = handler;
    let mut shutdown = std::pin::pin!(shutdown);
    serve_until_inner(Box::new(io), handler, shutdown.as_mut()).await
}

async fn serve_until_inner(
    mut io: Box<dyn MuxStream>,
    handler: Arc<dyn Handler>,
    shutdown: Pin<&mut (dyn Future<Output = ()> + Send)>,
) -> io::Result<()> {
    let mut prefix = Vec::with_capacity(HTTP2_PREFACE.len());
    for &expected in HTTP2_PREFACE {
        let mut byte = [0];
        if io.read(&mut byte).await? == 0 {
            return Ok(());
        }
        prefix.push(byte[0]);
        if byte[0] != expected {
            return serve_h1(PrefixedIo::new(io, prefix), handler.as_ref(), shutdown).await;
        }
    }
    serve_h2(PrefixedIo::new(io, prefix), handler, shutdown).await
}

async fn serve_h1(
    io: PrefixedIo<Box<dyn MuxStream>>,
    handler: &dyn Handler,
    mut shutdown: Pin<&mut (dyn Future<Output = ()> + Send)>,
) -> io::Result<()> {
    let (reader, mut writer) = tokio::io::split(io);
    let mut reader = BufReader::new(reader);
    let mut head = http1::read_head(&mut reader).await?;
    while let Some(request) = head {
        let no_body = if request.method == Method::HEAD {
            ResponseBody::Head
        } else {
            ResponseBody::Empty
        };
        if request.unsupported_expectation {
            http1::write_response(
                &mut writer,
                request.version,
                StatusCode::EXPECTATION_FAILED,
                true,
                no_body,
            )
            .await?;
            return writer.shutdown().await;
        }
        let action = dispatch(
            handler,
            &request.method,
            request
                .authority
                .as_ref()
                .map_or("", http::uri::Authority::as_str),
            request.proxy_auth.as_ref(),
        );
        let response_body = match &action {
            Dispatch::Reply { flush: false, .. } => no_body,
            _ => ResponseBody::Streaming,
        };
        let mut close = request.close
            || request.expect_continue
            || (request.version == Version::HTTP_10 && response_body == ResponseBody::Streaming);
        let mut body = request.body.reader(&mut reader);
        if !close {
            close = if matches!(request.body, Body::Fixed(size) if size >= HTTP1_DRAIN_LIMIT) {
                true
            } else {
                let mut remaining = (&mut body).take(HTTP1_DRAIN_LIMIT + 1);
                tokio::io::copy(&mut remaining, &mut tokio::io::sink())
                    .await
                    .map_or(true, |length| length > HTTP1_DRAIN_LIMIT)
            };
        }
        http1::write_response(
            &mut writer,
            request.version,
            action.status(),
            close,
            response_body,
        )
        .await?;
        if response_body == ResponseBody::Streaming {
            let mut stream = BodyStream::new(body, &mut writer, request.version);
            action.relay(handler, &mut stream).await;
            stream.shutdown().await?;
        }
        if close {
            return writer.shutdown().await;
        }
        head = tokio::select! {
            biased;
            () = &mut shutdown => return writer.shutdown().await,
            result = timeout(IDLE_TIMEOUT, http1::read_head(&mut reader)) => match result {
                Ok(result) => result?,
                Err(_) => return writer.shutdown().await,
            },
        };
    }
    writer.shutdown().await
}

async fn serve_h2(
    io: PrefixedIo<Box<dyn MuxStream>>,
    handler: Arc<dyn Handler>,
    mut shutdown: Pin<&mut (dyn Future<Output = ()> + Send)>,
) -> io::Result<()> {
    const WINDOW_SIZE: u32 = 1 << 20;
    const MAX_HEADER_LIST_SIZE: u32 = (1 << 20) + 320;
    let mut connection = h2::server::Builder::new()
        .max_concurrent_streams(250)
        .initial_window_size(WINDOW_SIZE)
        .initial_connection_window_size(WINDOW_SIZE)
        .max_frame_size(1 << 20)
        .max_header_list_size(MAX_HEADER_LIST_SIZE)
        .header_table_size(4096)
        .handshake(io)
        .await
        .map_err(io::Error::other)?;
    let mut streams = JoinSet::new();
    let idle = sleep(IDLE_TIMEOUT);
    let mut draining = false;
    tokio::pin!(idle);
    loop {
        tokio::select! {
            () = &mut shutdown, if !draining => {
                draining = true;
                connection.graceful_shutdown();
            }
            incoming = connection.accept() => {
                let Some((request, response)) = incoming.transpose().map_err(io::Error::other)? else {
                    return Ok(());
                };
                let handler = handler.clone();
                streams.spawn(async move {
                    let _ = serve_h2_request(request, response, handler.as_ref()).await;
                });
            }
            _ = streams.join_next(), if !streams.is_empty() => {
                if streams.is_empty() {
                    idle.as_mut().reset(Instant::now() + IDLE_TIMEOUT);
                }
            }
            () = &mut idle, if streams.is_empty() => {
                connection.graceful_shutdown();
                let _ = timeout(Duration::from_secs(1), poll_fn(|cx| connection.poll_closed(cx))).await;
                return Ok(());
            }
        }
    }
}

async fn serve_h2_request(
    request: Request<h2::RecvStream>,
    mut sender: h2::server::SendResponse<bytes::Bytes>,
    handler: &dyn Handler,
) -> io::Result<()> {
    let authority = request
        .uri()
        .authority()
        .map_or("", http::uri::Authority::as_str);
    let result = dispatch(
        handler,
        request.method(),
        authority,
        request.headers().get(PROXY_AUTHORIZATION),
    );
    let mut response = Response::builder()
        .status(result.status())
        .header(DATE, httpdate::fmt_http_date(SystemTime::now()));
    if request.method() != Method::HEAD && matches!(&result, Dispatch::Reply { flush: false, .. }) {
        response = response.header(CONTENT_LENGTH, "0");
    }
    let response = response.body(()).map_err(io::Error::other)?;
    let end_stream = matches!(&result, Dispatch::Reply { .. });
    let send = sender
        .send_response(response, end_stream)
        .map_err(io::Error::other)?;
    if !end_stream {
        let mut stream = Http2Stream::from_bodies(send, request.into_body());
        result.relay(handler, &mut stream).await;
        stream.shutdown().await?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::sync::oneshot;

    struct Echo;

    impl Handler for Echo {
        fn verify_user(&self, username: &[u8], password: &[u8]) -> Option<String> {
            (username == b"u" && password == b"p").then(|| "u".into())
        }

        fn relay<'a>(&'a self, _: Target, _: String, stream: &'a mut dyn MuxStream) -> Relay<'a> {
            Box::pin(async move {
                let mut data = [0; 4];
                stream.read_exact(&mut data).await?;
                stream.write_all(&data).await
            })
        }
    }

    #[tokio::test]
    async fn shutdown_closes_an_idle_http1_keepalive() {
        let (mut client, server) = tokio::io::duplex(1024);
        let (stop, shutdown) = oneshot::channel();
        let serving = tokio::spawn(serve_until(server, Arc::new(Echo), async {
            shutdown.await.unwrap();
        }));
        timeout(Duration::from_secs(2), async {
            client
                .write_all(b"CONNECT _check HTTP/1.1\r\nHost: _check\r\nProxy-Authorization: Basic dTpw\r\n\r\n")
                .await
                .unwrap();
            let mut reply = Vec::new();
            while !reply.ends_with(b"\r\n0\r\n\r\n") {
                reply.push(client.read_u8().await.unwrap());
            }
            assert!(reply.starts_with(b"HTTP/1.1 200 "));
            stop.send(()).unwrap();
            assert_eq!(client.read(&mut [0]).await.unwrap(), 0);
            serving.await.unwrap().unwrap();
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn shutdown_allows_an_active_http2_tunnel_to_finish() {
        let (client, server) = tokio::io::duplex(4096);
        let (stop, shutdown) = oneshot::channel();
        let (ready, draining) = oneshot::channel();
        let serving = tokio::spawn(serve_until(server, Arc::new(Echo), async {
            shutdown.await.unwrap();
            ready.send(()).unwrap();
        }));
        timeout(Duration::from_secs(2), async {
            let (mut client, driver) = h2::client::handshake(client).await.unwrap();
            let driver = tokio::spawn(driver);
            let request = Request::connect("localhost:443")
                .header(PROXY_AUTHORIZATION, "Basic dTpw")
                .body(())
                .unwrap();
            let (reply, mut send) = client.send_request(request, false).unwrap();
            let reply = reply.await.unwrap();
            assert_eq!(reply.status(), StatusCode::OK);
            stop.send(()).unwrap();
            draining.await.unwrap();
            send.send_data(bytes::Bytes::from_static(b"held"), true)
                .unwrap();
            let mut body = reply.into_body();
            assert_eq!(body.data().await.unwrap().unwrap(), b"held"[..]);
            serving.await.unwrap().unwrap();
            driver.await.unwrap().unwrap();
        })
        .await
        .unwrap();
    }
}
