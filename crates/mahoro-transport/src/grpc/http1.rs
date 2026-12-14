//! HTTP/1 defaults shared by named Gun, WebSocket, XHTTP and Mekya listeners.

use std::time::Duration;

use http::header::{CONNECTION, CONTENT_LENGTH, EXPECT};
use http::{HeaderValue, Method, Request, Response, StatusCode, Version};
use http_body_util::{BodyExt, Limited};
use hyper::body::Incoming;
use hyper::server::conn::http1::Builder;
use hyper_util::rt::TokioTimer;

/// Go's http.DefaultMaxHeaderBytes plus its 4096-byte reader allowance.
const READ_LIMIT: usize = (1 << 20) + 4096;
/// Largest safe eager reservation in http::HeaderMap.
const FIELD_LIMIT: usize = 24_576;

pub fn builder(timeout: Duration) -> Builder {
    let mut builder = Builder::new();
    builder
        .timer(TokioTimer::new())
        .keep_alive_read_timeout(timeout, 4)
        .go_request_errors(true)
        .max_buf_size(READ_LIMIT)
        .max_header_size(READ_LIMIT)
        .max_headers(FIELD_LIMIT);
    builder
}

/// Go handles Expect and server-wide OPTIONS requests before dispatching to
/// any configured tunnel handler. An OPTIONS body of up to 4 KiB is drained.
pub async fn preflight<T>(
    request: &mut Request<Incoming>,
    empty: impl FnOnce() -> T,
) -> Option<Response<T>> {
    if request.version() == Version::HTTP_2 {
        return None;
    }
    if let Some(expect) = request.headers().get(EXPECT)
        && !expect.is_empty()
        && !expect
            .as_bytes()
            .split(|&c| c == b',')
            .any(|value| value.trim_ascii().eq_ignore_ascii_case(b"100-continue"))
    {
        let mut response = Response::new(empty());
        *response.status_mut() = StatusCode::EXPECTATION_FAILED;
        response
            .headers_mut()
            .insert(CONNECTION, HeaderValue::from_static("close"));
        return Some(response);
    }
    if request.method() != Method::OPTIONS || request.uri() != "*" {
        return None;
    }
    let mut response = Response::new(empty());
    response
        .headers_mut()
        .insert(CONTENT_LENGTH, HeaderValue::from_static("0"));
    if Limited::new(request.body_mut(), 4096)
        .collect()
        .await
        .is_err()
    {
        response
            .headers_mut()
            .insert(CONNECTION, HeaderValue::from_static("close"));
    }
    Some(response)
}
