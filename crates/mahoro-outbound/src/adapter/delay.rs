use std::future::Future;
use std::io;
use std::time::Duration;

use bytes::Bytes;
use http::header::{HOST, USER_AGENT};
use http::{Method, Request};
use http_body_util::Empty;
use hyper::client::conn::http1;
use hyper_util::rt::TokioIo;
use mahoro_common::constant::LogLevel;
use mahoro_common::metadata::{Metadata, Network};
use mahoro_tls::ca::global_trust_roots;
use mahoro_tls::client::TlsClient;
use tokio::time::{Instant, timeout_at};

use super::{BoxedStream, DialContext, ProxyAdapter, parse_http_url};

const REQUEST_TIMEOUT: Duration = Duration::from_secs(30);
const TLS_TIMEOUT: Duration = Duration::from_secs(10);

pub(super) async fn measure(
    adapter: &dyn ProxyAdapter,
    context: &DialContext,
    url: &str,
    timeout: Duration,
) -> io::Result<(u16, u16)> {
    if timeout.is_zero() {
        return Err(timed_out());
    }
    let deadline = Instant::now() + timeout;
    let unified = context
        .proxy_dialer
        .as_deref()
        .is_some_and(|runtime| runtime.unified_delay());
    let (use_tls, host, port, path) = parse_http_url(url)?;
    let authority = if host.contains(':') {
        format!("[{host}]")
    } else {
        host.clone()
    };
    let authority = if port == (if use_tls { 443 } else { 80 }) {
        authority
    } else {
        format!("{authority}:{port}")
    };
    let request = || {
        Request::builder()
            .method(Method::HEAD)
            .uri(&path)
            .header(HOST, &authority)
            .header(USER_AGENT, "Go-http-client/1.1")
            .body(Empty::<Bytes>::new())
            .map_err(io::Error::other)
    };
    let destination = Metadata {
        network: Network::Tcp,
        host: host.clone(),
        dst_port: port,
        ..Default::default()
    };

    let cold_start = Instant::now();
    let stream = until(deadline, adapter.dial_tcp(&destination, context)).await?;
    let request_deadline = deadline.min(Instant::now() + REQUEST_TIMEOUT);
    let stream: BoxedStream = if use_tls {
        let roots = global_trust_roots(context.custom_trust_certificates());
        let tls = TlsClient::new_with_trust_roots(roots).map_err(io::Error::other)?;
        let stream = until(request_deadline.min(Instant::now() + TLS_TIMEOUT), async {
            tls.connect(stream, &host).await.map_err(io::Error::other)
        })
        .await?;
        Box::new(stream)
    } else {
        stream
    };

    let (mut sender, connection) = until(request_deadline, async {
        http1::handshake(TokioIo::new(stream))
            .await
            .map_err(io::Error::other)
    })
    .await?;
    // 连接和请求归同一个 future 所有，丢弃测速时同步释放套接字。
    let requests = async {
        let mut status = read_status(&mut sender, request()?, request_deadline).await?;
        // 不支持复用的服务器可以沿用首轮结果，但不能把第二轮的等待算进首轮延迟。
        let mut elapsed = cold_start.elapsed();
        if unified && !sender.is_closed() {
            let warm_start = Instant::now();
            let warm_deadline = deadline.min(warm_start + REQUEST_TIMEOUT);
            match read_status(&mut sender, request()?, warm_deadline).await {
                Ok(warm_status) => {
                    elapsed = warm_start.elapsed();
                    status = warm_status;
                }
                Err(error) if error.kind() == io::ErrorKind::TimedOut => return Err(error),
                Err(error) if !use_tls => {
                    context.log(LogLevel::Error, || {
                        format!(
                            "{} failed to get the second response from {url}: {error}",
                            adapter.name()
                        )
                    });
                    context.log(LogLevel::Warning, || {
                    "It is recommended to use HTTPS for provider.health-check.url and group.url to ensure better reliability. Due to some proxy providers hijacking test addresses and not being compatible with repeated HEAD requests, using HTTP may result in failed tests.".to_owned()
                });
                }
                Err(_) => {}
            }
        }
        Ok((status, (elapsed.as_millis() as u16).max(1)))
    };
    tokio::pin!(requests);
    tokio::select! {
        biased;
        result = &mut requests => result,
        _ = connection => requests.await,
    }
}

async fn read_status(
    sender: &mut http1::SendRequest<Empty<Bytes>>,
    request: Request<Empty<Bytes>>,
    deadline: Instant,
) -> io::Result<u16> {
    until(deadline, async {
        sender.ready().await.map_err(io::Error::other)?;
        let response = sender
            .send_request(request)
            .await
            .map_err(io::Error::other)?;
        Ok(response.status().as_u16())
    })
    .await
}

async fn until<T>(deadline: Instant, future: impl Future<Output = io::Result<T>>) -> io::Result<T> {
    timeout_at(deadline, future)
        .await
        .map_err(|_| timed_out())?
}

fn timed_out() -> io::Error {
    io::Error::new(io::ErrorKind::TimedOut, "URL test timed out")
}
