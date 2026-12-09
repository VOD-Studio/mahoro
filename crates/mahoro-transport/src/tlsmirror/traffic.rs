//! Requests sent over the TLS carrier while TLSMirror serves its data stream.

mod options;

use std::future::{pending, poll_fn};
use std::io;

use bytes::Bytes;
use http::header::{CONTENT_LENGTH, HOST, USER_AGENT};
use http::{HeaderName, HeaderValue, Method, Request, Uri, Version};
use http_body_util::{BodyExt, Empty};
use hyper::body::Incoming;
use hyper::client::conn::{http1, http2};
use hyper_util::rt::{TokioExecutor, TokioIo};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::sync::oneshot;
use tokio::task::JoinSet;
use tokio::time::{Instant, sleep};

use crate::http_path::request_path;

use options::Step;
pub use options::TrafficGenerator;

type Body = Empty<Bytes>;

enum Sender {
    Http1(http1::SendRequest<Body>),
    Http2(http2::SendRequest<Body>),
}

impl Sender {
    async fn send(&mut self, request: Request<Body>) -> io::Result<Incoming> {
        match self {
            Self::Http1(sender) => sender.send_request(request).await,
            Self::Http2(sender) => sender.send_request(request).await,
        }
        .map(http::Response::into_body)
        .map_err(io::Error::other)
    }
}

impl TrafficGenerator {
    pub(super) fn waits_for_ready(&self) -> bool {
        self.steps.iter().any(|step| step.ready)
    }

    pub(super) async fn drive(
        &self,
        io: impl AsyncRead + AsyncWrite + Unpin + Send + 'static,
        alpn: Option<&[u8]>,
        ready: oneshot::Sender<()>,
    ) {
        let mut driver = JoinSet::new();
        let io = TokioIo::new(io);
        let (mut sender, h2) = match alpn {
            Some(b"h2") => {
                let Ok((sender, connection)) = http2::handshake(TokioExecutor::new(), io).await
                else {
                    return;
                };
                driver.spawn(connection);
                (Sender::Http2(sender), true)
            }
            None | Some(b"" | b"http/1.1") => {
                let Ok((sender, mut connection)) = http1::Builder::new()
                    .title_case_headers(true)
                    .handshake(io)
                    .await
                else {
                    return;
                };
                driver.spawn(async move {
                    let _ = poll_fn(|cx| connection.poll_without_shutdown(cx)).await;
                    let _carrier = connection.into_parts().io;
                    pending::<Result<(), hyper::Error>>().await
                });
                (Sender::Http1(sender), false)
            }
            _ => return,
        };
        let mut ready = Some(ready);
        let mut downloads = JoinSet::new();
        if self
            .run(&mut sender, h2, &mut ready, &mut downloads)
            .await
            .is_err()
        {
            drop(ready);
            // A failed request ends the generator, while the TLS carrier remains owned
            // by the connection until it is closed.
            pending::<()>().await;
        }
    }

    async fn run(
        &self,
        sender: &mut Sender,
        h2: bool,
        ready: &mut Option<oneshot::Sender<()>>,
        downloads: &mut JoinSet<io::Result<()>>,
    ) -> io::Result<()> {
        let mut index = 0;
        while let Some(step) = self.steps.get(index) {
            while downloads.try_join_next().is_some() {}
            let request = step.request(h2)?;
            let started = Instant::now();
            let body = sender.send(request).await?;
            if h2 && step.continue_downloading {
                downloads.spawn(drain(body));
            } else {
                drain(body).await?;
            }
            let remaining = step.wait.sample().saturating_sub(started.elapsed());
            if !remaining.is_zero() {
                sleep(remaining).await;
            }
            if step.ready
                && let Some(ready) = ready.take()
            {
                let _ = ready.send(());
            }
            index = step.next_index(index)?;
        }
        Ok(())
    }
}

async fn drain(mut body: Incoming) -> io::Result<()> {
    while let Some(frame) = body.frame().await {
        frame.map_err(io::Error::other)?;
    }
    Ok(())
}

impl Step {
    fn next_index(&self, index: usize) -> io::Result<usize> {
        if self.next.is_empty() {
            return Ok(index + 1);
        }
        let total = self.next.iter().fold(0i32, |total, candidate| {
            total.wrapping_add(candidate.weight)
        });
        if total <= 0 {
            return Err(io::Error::other(format!(
                "tlsmirror: invalid next-step weight total {total}"
            )));
        }
        Ok(self.select_index(index, rand::random_range(0..total)))
    }

    fn select_index(&self, index: usize, selected: i32) -> usize {
        let mut cursor = 0i32;
        for candidate in &self.next {
            // The reference checks the cumulative weight before adding this candidate.
            if cursor >= selected {
                return candidate.location as usize;
            }
            cursor = cursor.wrapping_add(candidate.weight);
        }
        index + 1
    }

    fn request(&self, h2: bool) -> io::Result<Request<Body>> {
        let method = if self.method.is_empty() {
            Method::GET
        } else {
            Method::from_bytes(self.method.as_bytes()).map_err(io::Error::other)?
        };
        let path = request_path(&self.path);
        let host = request_host(&self.host)?;
        let uri = if h2 {
            Uri::builder()
                .scheme("https")
                .authority(host.as_str())
                .path_and_query(path.as_ref())
                .build()
                .map_err(io::Error::other)?
        } else {
            path.parse::<Uri>().map_err(io::Error::other)?
        };
        let mut request = Request::builder()
            .method(method.clone())
            .uri(uri)
            .version(if h2 {
                Version::HTTP_2
            } else {
                Version::HTTP_11
            })
            .body(Body::new())
            .map_err(io::Error::other)?;
        let headers = request.headers_mut();
        if !h2 {
            headers.insert(
                HOST,
                HeaderValue::from_str(&host).map_err(io::Error::other)?,
            );
        }
        for header in &self.headers {
            if header.name.is_empty() {
                continue;
            }
            let name = match HeaderName::from_bytes(header.name.as_bytes()) {
                Ok(name) => name,
                Err(_) if !h2 => continue,
                Err(error) => return Err(io::Error::other(error)),
            };
            if name == HOST || name == CONTENT_LENGTH {
                continue;
            }
            let values = (!header.value.is_empty())
                .then_some(&header.value)
                .into_iter()
                .chain(&header.values);
            for value in values {
                let value = if h2 {
                    HeaderValue::from_str(value)
                } else {
                    HeaderValue::from_str(value.replace(['\n', '\r'], " ").trim())
                }
                .map_err(io::Error::other)?;
                headers.append(name.clone(), value);
            }
        }
        let agent = headers.get(USER_AGENT).cloned().unwrap_or_else(|| {
            HeaderValue::from_static(if h2 {
                "Go-http-client/2.0"
            } else {
                "Go-http-client/1.1"
            })
        });
        headers.remove(USER_AGENT);
        if !agent.is_empty() {
            headers.insert(USER_AGENT, agent);
        }
        if matches!(method, Method::POST | Method::PUT | Method::PATCH) {
            headers.insert(CONTENT_LENGTH, HeaderValue::from_static("0"));
        }
        Ok(request)
    }
}

fn request_host(host: &str) -> io::Result<String> {
    if host.is_empty() {
        return Ok(String::new());
    }
    // Authority extracts the host after IDNA conversion for domain names. An IPv6
    // literal is already an ASCII authority and keeps the brackets required by HTTP.
    let authority = match host.parse::<http::uri::Authority>() {
        Ok(authority) => authority,
        Err(_) => idna::domain_to_ascii(host)
            .map_err(io::Error::other)?
            .parse::<http::uri::Authority>()
            .map_err(io::Error::other)?,
    };
    Ok(authority.host().to_owned())
}

#[cfg(test)]
mod tests;
