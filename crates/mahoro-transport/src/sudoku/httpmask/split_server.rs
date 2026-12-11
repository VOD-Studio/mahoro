use std::future::Future;
use std::io;
use std::pin::Pin;
use std::task::{Context, Poll, ready};

use ::http::StatusCode;
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt, BufReader, ReadBuf};

use super::super::raw::{HTTPMASK_COVER_PATHS, PrefixedIo};
use super::http::Head;
use super::split_authorize::response_body;
use super::split_codec::{
    BodyReader, PullEnd, RequestBody, SplitMode, UploadError as BodyError, append_chunk,
    parse_sequence,
};
use super::split_session::{PullRead, SplitIo, SplitSession, SplitSessions, UploadError};
use super::{Request, auth, query_value, target_parts};

const SESSION_PATH: &[u8] = b"/session";
const PULL_PATH: &[u8] = b"/stream";
const UPLOAD_PATH: &[u8] = b"/api/v1/upload";

const STREAM_ONE_HEADER: &[u8] = b"HTTP/1.1 200 OK\r\n\
    Content-Type: application/octet-stream\r\nTransfer-Encoding: chunked\r\n\
    Cache-Control: no-store\r\nPragma: no-cache\r\nConnection: keep-alive\r\n\
    X-Accel-Buffering: no\r\n\r\n";
const PULL_HEADER: &[u8] = b"HTTP/1.1 200 OK\r\n\
    Content-Type: application/octet-stream\r\nTransfer-Encoding: chunked\r\n\
    Trailer: X-Sudoku-Stream-EOF\r\nCache-Control: no-store\r\nPragma: no-cache\r\n\
    Connection: keep-alive\r\nX-Accel-Buffering: no\r\n\r\n";

pub(super) struct SplitServer<'a> {
    pub mode: SplitMode,
    pub path_root: &'a str,
    pub fallback: bool,
    pub sessions: &'a SplitSessions,
}

pub(super) enum SplitAccept<IO, S> {
    Authorized {
        stream: SplitIo,
        early: Option<S>,
    },
    FullDuplex {
        stream: StreamOne<PrefixedIo<IO>>,
    },
    PassThrough {
        stream: PrefixedIo<IO>,
        rejected: bool,
    },
    Done,
}

pub(super) async fn accept_split<IO, S, Prepare, Fut>(
    io: IO,
    head: Head,
    header_end: usize,
    config: SplitServer<'_>,
    prepare: Prepare,
) -> io::Result<SplitAccept<IO, S>>
where
    IO: AsyncRead + AsyncWrite + Unpin,
    Prepare: FnOnce(Vec<u8>) -> Fut,
    Fut: Future<Output = io::Result<(Vec<u8>, S)>>,
{
    let SplitServer {
        mode,
        path_root,
        fallback,
        sessions,
    } = config;
    let Some(request) = Request::parse(&head.bytes[..header_end]) else {
        return Ok(SplitAccept::PassThrough {
            stream: PrefixedIo::new(io, head.bytes),
            rejected: false,
        });
    };
    let Some((target, query)) = target_parts(request.target) else {
        return Ok(reject(io, head, fallback, StatusCode::BAD_REQUEST, "bad request").await);
    };
    let path = if path_root.is_empty() {
        Some(target.as_slice())
    } else {
        target
            .strip_prefix(b"/")
            .and_then(|path| path.strip_prefix(path_root.as_bytes()))
    };
    let Some(path) = path.filter(|path| {
        HTTPMASK_COVER_PATHS
            .iter()
            .any(|allowed| path == &allowed.as_bytes())
    }) else {
        return Ok(reject(io, head, fallback, StatusCode::NOT_FOUND, "not found").await);
    };
    let token = query_value(query, "token");

    if request.method.eq_ignore_ascii_case(b"GET") {
        if path == SESSION_PATH && token.is_empty() {
            let early = query_value(query, "ed");
            let Ok(payload) = auth::decode_base64(early.trim()) else {
                return Ok(
                    reject(io, head, fallback, StatusCode::BAD_REQUEST, "bad request").await,
                );
            };
            let (response, early) = if payload.is_empty() {
                (Vec::new(), None)
            } else {
                let Ok((response, state)) = prepare(payload).await else {
                    return Ok(
                        reject(io, head, fallback, StatusCode::NOT_FOUND, "not found").await,
                    );
                };
                (response, Some(state))
            };
            return authorize(io, sessions, &response, early).await;
        }
        if path != PULL_PATH || (token.is_empty() && mode == SplitMode::Stream) {
            return Ok(reject(io, head, fallback, StatusCode::BAD_REQUEST, "bad request").await);
        }
        if fallback && !sessions.contains(&token) {
            return Ok(reject(io, head, fallback, StatusCode::NOT_FOUND, "not found").await);
        }
        let Some(session) = sessions.get(&token) else {
            return Ok(reply(io, StatusCode::FORBIDDEN, "forbidden").await);
        };
        return pull(io, session, sessions, mode).await;
    }

    if !request.method.eq_ignore_ascii_case(b"POST") {
        return Ok(reject(io, head, fallback, StatusCode::BAD_REQUEST, "bad request").await);
    }
    if path == UPLOAD_PATH && !token.is_empty() {
        if query_value(query, "close") == "1" {
            sessions.close(&token);
            return Ok(reply(io, StatusCode::OK, "OK").await);
        }
        if query_value(query, "fin") == "1" {
            sessions.finish_upload(&token);
            return Ok(reply(io, StatusCode::OK, "OK").await);
        }
        if fallback && !sessions.contains(&token) {
            return Ok(reject(io, head, fallback, StatusCode::NOT_FOUND, "not found").await);
        }
        let Ok(framing) = request_body(&request) else {
            return Ok(if mode == SplitMode::Poll {
                reject(io, head, fallback, StatusCode::BAD_REQUEST, "bad request").await
            } else {
                reply(io, StatusCode::BAD_REQUEST, "bad request").await
            });
        };
        let Ok(sequence) = parse_sequence(&query_value(query, "seq")) else {
            return Ok(reject(io, head, fallback, StatusCode::BAD_REQUEST, "bad request").await);
        };
        let Some(session) = sessions.get(&token) else {
            return Ok(reply(io, StatusCode::FORBIDDEN, "forbidden").await);
        };
        return Ok(upload(io, head, framing, sequence, session, mode).await);
    }
    if mode == SplitMode::Poll {
        let message = if path == UPLOAD_PATH {
            "missing token"
        } else {
            "bad request"
        };
        return Ok(reject(io, head, fallback, StatusCode::BAD_REQUEST, message).await);
    }

    let mut io = io;
    io.write_all(STREAM_ONE_HEADER).await?;
    io.flush().await?;
    let framing = request_body(&request)?;
    let io = PrefixedIo::new(io, head.take_read_ahead());
    Ok(SplitAccept::FullDuplex {
        stream: StreamOne::new(io, framing),
    })
}

fn request_body(request: &Request<'_>) -> io::Result<RequestBody> {
    RequestBody::from_headers(
        &request.field("Transfer-Encoding"),
        &request.field("Content-Length"),
    )
}

async fn reject<IO: AsyncWrite + Unpin, S>(
    io: IO,
    head: Head,
    fallback: bool,
    status: StatusCode,
    body: &str,
) -> SplitAccept<IO, S> {
    if fallback {
        SplitAccept::PassThrough {
            stream: PrefixedIo::new(io, head.bytes),
            rejected: true,
        }
    } else {
        reply(io, status, body).await
    }
}

async fn reply<IO: AsyncWrite + Unpin, S>(
    mut io: IO,
    status: StatusCode,
    body: &str,
) -> SplitAccept<IO, S> {
    let reason = if status == StatusCode::PAYLOAD_TOO_LARGE {
        "Request Entity Too Large"
    } else {
        status
            .canonical_reason()
            .expect("known split response status")
    };
    let response = format!(
        "HTTP/1.1 {} {reason}\r\nContent-Type: text/plain\r\nContent-Length: {}\r\n\
         Connection: close\r\n\r\n{body}",
        status.as_u16(),
        body.len(),
    );
    let _ = io.write_all(response.as_bytes()).await;
    let _ = io.flush().await;
    SplitAccept::Done
}

struct PendingAuthorization<'a> {
    sessions: &'a SplitSessions,
    token: Option<&'a str>,
}

impl Drop for PendingAuthorization<'_> {
    fn drop(&mut self) {
        if let Some(token) = self.token {
            self.sessions.close(token);
        }
    }
}

async fn authorize<IO: AsyncWrite + Unpin, S>(
    mut io: IO,
    sessions: &SplitSessions,
    response_data: &[u8],
    early: Option<S>,
) -> io::Result<SplitAccept<IO, S>> {
    let Ok((token, stream)) = sessions.create() else {
        return Ok(reply(io, StatusCode::INTERNAL_SERVER_ERROR, "internal error").await);
    };
    let mut pending = PendingAuthorization {
        sessions,
        token: Some(&token),
    };
    let body = response_body(&token, response_data);
    let response = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nCache-Control: no-store\r\n\
         Pragma: no-cache\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len(),
    );
    io.write_all(response.as_bytes()).await?;
    io.flush().await?;
    pending.token = None;
    Ok(SplitAccept::Authorized { stream, early })
}

async fn upload<IO: AsyncRead + AsyncWrite + Unpin, S>(
    mut io: IO,
    head: Head,
    framing: RequestBody,
    sequence: u64,
    session: SplitSession,
    mode: SplitMode,
) -> SplitAccept<IO, S> {
    let reader = BufReader::new(PrefixedIo::new(&mut io, head.take_read_ahead()));
    let mut body = framing.reader(reader);
    let payload = match mode.read_upload(&mut body, framing.declared_len()).await {
        Ok(payload) => payload,
        Err(BodyError::TooLarge) => {
            return reply(io, StatusCode::PAYLOAD_TOO_LARGE, "too large").await;
        }
        Err(BodyError::Body(_)) => return reply(io, StatusCode::BAD_REQUEST, "bad request").await,
    };
    let (status, message) = match session.upload(sequence, payload.into()).await {
        Ok(()) => (StatusCode::OK, "OK"),
        Err(UploadError::Gap) => (StatusCode::CONFLICT, "sequence gap"),
        Err(UploadError::Gone | UploadError::Io(_)) => (StatusCode::GONE, "gone"),
    };
    reply(io, status, message).await
}

async fn write_response(io: &mut (impl AsyncWrite + Unpin), bytes: &[u8]) -> io::Result<()> {
    io.write_all(bytes).await?;
    io.flush().await
}

async fn pull<IO: AsyncWrite + Unpin, S>(
    mut io: IO,
    session: SplitSession,
    sessions: &SplitSessions,
    mode: SplitMode,
) -> io::Result<SplitAccept<IO, S>> {
    let Some(mut lease) = session.acquire_pull().await else {
        return Ok(reply(io, StatusCode::FORBIDDEN, "forbidden").await);
    };
    let cancel = lease.cancellation().clone();
    tokio::select! {
        biased;
        _ = cancel.cancelled() => return Ok(SplitAccept::Done),
        result = write_response(&mut io, PULL_HEADER) => result?,
    }

    let mut frame = Vec::new();
    let end = loop {
        match lease.next().await {
            PullRead::Data(payload) => {
                frame.clear();
                mode.append_pull_frame(&mut frame, payload);
                let write =
                    tokio::time::timeout(sessions.pull_timeout(), write_response(&mut io, &frame));
                tokio::select! {
                    biased;
                    _ = cancel.cancelled() => return Ok(SplitAccept::Done),
                    result = write => {
                        if !matches!(result, Ok(Ok(()))) {
                            return Ok(SplitAccept::Done);
                        }
                    }
                }
                lease.consume_pending();
            }
            PullRead::Timeout => {
                if mode == SplitMode::Poll {
                    lease.touch();
                }
                break PullEnd::Idle;
            }
            PullRead::Eof => {
                lease.finish_downlink();
                break PullEnd::Eof;
            }
            PullRead::Cancelled => return Ok(SplitAccept::Done),
        }
    };
    tokio::select! {
        biased;
        _ = cancel.cancelled() => {}
        _ = write_response(&mut io, mode.pull_end(end)) => {}
    }
    Ok(SplitAccept::Done)
}

/// The older stream POST format reads one request body and writes chunked data on the same socket.
pub struct StreamOne<IO> {
    reader: BodyReader<BufReader<IO>>,
    pending: Vec<u8>,
    written: usize,
    write_closed: bool,
}

impl<IO: AsyncRead + Unpin> StreamOne<IO> {
    fn new(io: IO, framing: RequestBody) -> Self {
        Self {
            reader: framing.reader(BufReader::new(io)),
            pending: Vec::new(),
            written: 0,
            write_closed: false,
        }
    }
}

impl<IO: AsyncRead + Unpin> AsyncRead for StreamOne<IO> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().reader).poll_read(cx, buf)
    }
}

impl<IO: AsyncRead + AsyncWrite + Unpin> StreamOne<IO> {
    fn poll_pending(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        while self.written < self.pending.len() {
            let written = ready!(
                Pin::new(self.reader.get_mut()).poll_write(cx, &self.pending[self.written..])
            )?;
            if written == 0 {
                return Poll::Ready(Err(io::ErrorKind::WriteZero.into()));
            }
            self.written += written;
        }
        self.pending.clear();
        self.written = 0;
        Poll::Ready(Ok(()))
    }

    fn poll_drain(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        ready!(self.poll_pending(cx))?;
        Pin::new(self.reader.get_mut()).poll_flush(cx)
    }
}

impl<IO: AsyncRead + AsyncWrite + Unpin> AsyncWrite for StreamOne<IO> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        if this.write_closed {
            return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
        }
        if bytes.is_empty() {
            return Poll::Ready(Ok(0));
        }
        ready!(this.poll_drain(cx))?;
        append_chunk(&mut this.pending, bytes);
        if let Poll::Ready(result) = this.poll_drain(cx) {
            result?;
        }
        Poll::Ready(Ok(bytes.len()))
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.get_mut().poll_drain(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if !this.write_closed {
            ready!(this.poll_pending(cx))?;
            this.pending
                .extend_from_slice(SplitMode::Stream.pull_end(PullEnd::Normal));
            this.write_closed = true;
        }
        ready!(this.poll_drain(cx))?;
        Pin::new(this.reader.get_mut()).poll_shutdown(cx)
    }
}

#[cfg(test)]
mod tests;
