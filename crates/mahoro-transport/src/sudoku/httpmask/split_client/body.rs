use std::io;
use std::pin::Pin;
use std::task::{Context, Poll, ready};

use bytes::{Buf as _, Bytes};
use http_body::Body as _;
use hyper::body::Incoming;
use tokio::io::{AsyncBufRead, AsyncRead, ReadBuf};

use super::super::split_codec::STREAM_EOF_HEADER;

/// Presents Hyper's decoded body to the payload codec while retaining the EOF trailer.
pub(super) struct PullBody {
    body: Incoming,
    chunk: Bytes,
    stream_eof: bool,
}

impl PullBody {
    pub(super) fn new(body: Incoming) -> Self {
        Self {
            body,
            chunk: Bytes::new(),
            stream_eof: false,
        }
    }

    pub(super) fn stream_eof(&self) -> bool {
        self.stream_eof
    }
}

impl AsyncBufRead for PullBody {
    fn poll_fill_buf(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<&[u8]>> {
        let this = self.get_mut();
        while this.chunk.is_empty() {
            let Some(frame) = ready!(Pin::new(&mut this.body).poll_frame(cx)) else {
                break;
            };
            match frame.map_err(io::Error::other)?.into_data() {
                Ok(data) => this.chunk = data,
                Err(frame) => {
                    if let Some(trailers) = frame.trailers_ref() {
                        this.stream_eof = trailers
                            .get(STREAM_EOF_HEADER)
                            .is_some_and(|value| value == "1");
                    }
                }
            }
        }
        Poll::Ready(Ok(&this.chunk))
    }

    fn consume(mut self: Pin<&mut Self>, count: usize) {
        self.chunk.advance(count);
    }
}

impl AsyncRead for PullBody {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        let slice = ready!(self.as_mut().poll_fill_buf(cx))?;
        let count = buf.remaining().min(slice.len());
        buf.put_slice(&slice[..count]);
        self.consume(count);
        Poll::Ready(Ok(()))
    }
}
