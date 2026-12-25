//! Bidirectional TCP stream relay with pooled buffers, bulk-transport fast paths, and cancellation.

use std::io;

use mahoro_common::buffer_pool::PooledBuffer;
use mahoro_common::conn_trace::{FlowTrace, TraceStage};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::Notify;

use crate::stats::ConnectionTracker;

use super::tcp::{FIRST_PAYLOAD_LIMIT, InboundStream};

// Aligned to 4 × Shadowsocks AEAD max chunk (0x3fff = 16,383 bytes) to avoid tiny tail chunks.
pub(super) const RELAY_BUF_SIZE: usize = if cfg!(feature = "low-memory") {
    0x3fff
} else {
    4 * 0x3fff
};

pub(super) struct CopyDir {
    buf: PooledBuffer,
    prefix: Vec<u8>,
    prefix_pos: usize,
    pos: usize,
    cap: usize,
    read_done: bool,
    read_error: Option<io::Error>,
    need_flush: bool,
}

impl CopyDir {
    pub(super) fn new(prefix: Vec<u8>) -> Self {
        Self {
            buf: PooledBuffer::new(0),
            prefix,
            prefix_pos: 0,
            pos: 0,
            cap: 0,
            read_done: false,
            read_error: None,
            need_flush: false,
        }
    }

    pub(super) fn poll_copy<R, W>(
        &mut self,
        cx: &mut std::task::Context<'_>,
        rd: &mut R,
        wr: &mut W,
        transferred: &mut usize,
        mut bulk: impl FnMut(
            &mut R,
            &mut W,
            &mut std::task::Context<'_>,
            &mut [u8],
            &mut Option<io::Error>,
        ) -> Option<std::task::Poll<io::Result<usize>>>,
    ) -> std::task::Poll<io::Result<()>>
    where
        R: AsyncRead + Unpin,
        W: AsyncWrite + Unpin,
    {
        use std::pin::Pin;
        use std::task::{Poll, ready};

        const MAX_ITERS_PER_POLL: usize = 16;
        let mut iters = 0usize;

        while self.prefix_pos < self.prefix.len() {
            let n = ready!(Pin::new(&mut *wr).poll_write(cx, &self.prefix[self.prefix_pos..]))?;
            if n == 0 {
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::WriteZero,
                    "write zero byte into writer",
                )));
            }
            self.prefix_pos += n;
            *transferred += n;
            self.need_flush = true;
        }
        if !self.prefix.is_empty() {
            self.prefix = Vec::new();
            self.prefix_pos = 0;
        }

        loop {
            while self.pos < self.cap {
                let n = ready!(Pin::new(&mut *wr).poll_write(cx, &self.buf[self.pos..self.cap]))?;
                if n == 0 {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "write zero byte into writer",
                    )));
                }
                self.pos += n;
                *transferred += n;
                self.need_flush = true;
            }
            // Don't reserve two full relay windows for idle or one-way streams.
            // Grow only after forwarding a full initial read, never mid-write.
            if self.cap != 0 && self.cap == self.buf.len() && self.cap < RELAY_BUF_SIZE {
                self.buf = PooledBuffer::new_unzeroed(RELAY_BUF_SIZE);
            }
            self.pos = 0;
            self.cap = 0;

            if self.read_done {
                if self.need_flush {
                    ready!(Pin::new(&mut *wr).poll_flush(cx))?;
                    self.need_flush = false;
                }
                if let Some(error) = self.read_error.take() {
                    return Poll::Ready(Err(error));
                }
                let _ = ready!(Pin::new(&mut *wr).poll_shutdown(cx));
                return Poll::Ready(Ok(()));
            }

            if iters >= MAX_ITERS_PER_POLL {
                cx.waker().wake_by_ref();
                return Poll::Pending;
            }

            if let Some(result) = bulk(rd, wr, cx, &mut self.buf, &mut self.read_error) {
                match result {
                    Poll::Ready(Ok(0)) => self.read_done = true,
                    Poll::Ready(Ok(n)) => {
                        *transferred += n;
                        self.need_flush = true;
                        iters += 1;
                    }
                    Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                    Poll::Pending => {
                        if self.need_flush {
                            ready!(Pin::new(&mut *wr).poll_flush(cx))?;
                            self.need_flush = false;
                        }
                        return Poll::Pending;
                    }
                }
                continue;
            }

            // Borrowed plaintext needs no second window, even for the first read.
            if self.buf.is_empty() {
                self.buf = PooledBuffer::new_unzeroed(FIRST_PAYLOAD_LIMIT);
            }
            // Framed readers may expose one record at a time.
            // Batch ready bulk records, never wait for another one or split
            // a 16 KiB record just to fill the tail of the relay window.
            loop {
                iters += 1;
                let mut read_buf = ReadBuf::new(&mut self.buf[self.cap..]);
                match Pin::new(&mut *rd).poll_read(cx, &mut read_buf) {
                    Poll::Ready(Ok(())) => {
                        let n = read_buf.filled().len();
                        self.cap += n;
                        self.read_done = n == 0;
                        if n < FIRST_PAYLOAD_LIMIT
                            || read_buf.remaining() < 16 * 1024
                            || iters == MAX_ITERS_PER_POLL
                        {
                            break;
                        }
                    }
                    Poll::Ready(Err(err)) => {
                        // Deliver verified records preceding a failed one, even
                        // if the writer has to suspend halfway through the batch.
                        self.read_error = Some(err);
                        self.read_done = true;
                        break;
                    }
                    Poll::Pending if self.cap != 0 => break,
                    Poll::Pending => {
                        if self.need_flush {
                            ready!(Pin::new(&mut *wr).poll_flush(cx))?;
                            self.need_flush = false;
                        }
                        return Poll::Pending;
                    }
                }
            }
        }
    }
}

/// Forward the reader's own plaintext slice. Leave any unwritten suffix in
/// the reader, including when a full socket returns Pending.
pub(super) fn poll_buffered_write(
    cx: &mut std::task::Context<'_>,
    reader: &mut (impl tokio::io::AsyncBufRead + Unpin),
    writer: &mut (impl AsyncWrite + Unpin),
) -> std::task::Poll<io::Result<usize>> {
    use std::pin::Pin;
    use std::task::{Poll, ready};

    let bytes = ready!(Pin::new(&mut *reader).poll_fill_buf(cx))?;
    if bytes.is_empty() {
        return Poll::Ready(Ok(0));
    }
    let n = ready!(Pin::new(writer).poll_write(cx, bytes))?;
    if n == 0 {
        return Poll::Ready(Err(io::ErrorKind::WriteZero.into()));
    }
    Pin::new(reader).consume(n);
    Poll::Ready(Ok(n))
}

/// Bidirectional stream relay tracking upload/download bytes and supporting API force-close.
pub(super) async fn relay_bidirectional(
    mut a: InboundStream<'_>,
    mut b: mahoro_outbound::adapter::BoxedStream,
    prefix: Vec<u8>,
    tracker: &ConnectionTracker,
    cancel: &Notify,
    trace: Option<&FlowTrace>,
) -> io::Result<()> {
    use mahoro_outbound::adapter::{BoxedStream, relay_transport};
    use mahoro_tls::client::TlsStream;
    use mahoro_transport::shadowsocks::SsStream;

    let mut up = CopyDir::new(prefix);
    let mut down = CopyDir::new(Vec::new());
    let mut up_done = false;
    let mut down_done = false;
    let mut first_reply_recorded = trace.is_none();

    let copy = std::future::poll_fn(|cx| {
        use std::task::Poll;
        // Publish once per bounded poll, including partial progress before
        // Pending or an error. No counters are left outstanding across awaits.
        if !up_done {
            let mut bytes = 0;
            let result = up.poll_copy(
                cx,
                &mut a,
                &mut b,
                &mut bytes,
                |src, dst, cx, scratch, read_error| {
                    let InboundStream::Tcp(tcp) = src else {
                        return None;
                    };
                    let transport = relay_transport(dst.as_mut())?;
                    if let Some(ss) = transport.downcast_mut::<SsStream<BoxedStream>>() {
                        return ss.poll_tcp_upload(cx, tcp, FIRST_PAYLOAD_LIMIT, RELAY_BUF_SIZE);
                    }
                    if scratch.len() != RELAY_BUF_SIZE {
                        return None;
                    }
                    transport
                        .downcast_mut::<mahoro_transport::vmess::VmessStream<BoxedStream>>()?
                        .poll_tcp_upload(cx, tcp, scratch, read_error)
                },
            );
            tracker.record_upload(bytes as i64);
            if let Poll::Ready(res) = result {
                res?;
                up_done = true;
            }
        }
        if !down_done {
            let mut bytes = 0;
            let result = down.poll_copy(cx, &mut b, &mut a, &mut bytes, |src, dst, cx, _, _| {
                let InboundStream::Tcp(tcp) = dst else {
                    return None;
                };
                let tls =
                    relay_transport(src.as_mut())?.downcast_mut::<TlsStream<BoxedStream>>()?;
                Some(poll_buffered_write(cx, tls, tcp))
            });
            tracker.record_download(bytes as i64);
            if !first_reply_recorded
                && bytes > 0
                && let Some(flow) = trace
            {
                first_reply_recorded = true;
                flow.record_stage(TraceStage::FirstReply { bytes });
            }
            if let Poll::Ready(res) = result {
                res?;
                down_done = true;
            }
        }
        if up_done && down_done {
            Poll::Ready(Ok(()))
        } else {
            Poll::Pending
        }
    });

    tokio::select! {
        _ = cancel.notified() => Ok(()),
        res = copy => res,
    }
}
