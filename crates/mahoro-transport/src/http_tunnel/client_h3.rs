//! Client-side HTTP/3 I/O. TrustTunnel may start uploading before the response
//! arrives; NaiveProxy checks the response and negotiates padding first.

use std::io;
use std::task::{Context, Poll, ready};

use bytes::{Buf, Bytes};
use h3::client::{self, RequestStream, SendRequest};
use h3::error::Code;
use quinn_jls::{Connection, VarInt};
use tokio::io::ReadBuf;
use tokio::task::JoinHandle;

use crate::hysteria2::http3::{Http3Connection, Open, Receive, Transmit};

use super::WRITE_CHUNK;

const MAX_RESPONSE_HEADER_SIZE: u64 = 10 << 20;

pub(crate) async fn start(
    connection: &Connection,
) -> io::Result<(SendRequest<Open, Bytes>, JoinHandle<()>)> {
    let (mut connection, sender) = client::builder()
        .max_field_section_size(MAX_RESPONSE_HEADER_SIZE)
        .send_grease(false)
        .build(Http3Connection::new(connection.clone()))
        .await
        .map_err(io::Error::other)?;
    let driver = tokio::spawn(async move {
        let _ = connection.wait_idle().await;
    });
    Ok((sender, driver))
}

pub(crate) fn close(connection: &Connection, driver: &JoinHandle<()>) {
    connection.close(
        VarInt::from_u32(Code::H3_NO_ERROR.value() as u32),
        b"client closed",
    );
    driver.abort();
}

pub(crate) struct SendBody {
    stream: RequestStream<Transmit, Bytes>,
    finished: bool,
}

impl SendBody {
    pub(crate) fn new(stream: RequestStream<Transmit, Bytes>) -> Self {
        Self {
            stream,
            finished: false,
        }
    }

    pub(crate) fn poll_write(
        &mut self,
        cx: &mut Context<'_>,
        input: &[u8],
    ) -> Poll<io::Result<usize>> {
        if input.is_empty() {
            return Poll::Ready(Ok(0));
        }
        if self.finished {
            return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
        }
        ready!(self.stream.poll_send_ready(cx)).map_err(io::Error::other)?;
        let count = input.len().min(WRITE_CHUNK);
        self.stream
            .start_send_data(Bytes::copy_from_slice(&input[..count]))
            .map_err(io::Error::other)?;
        if let Poll::Ready(result) = self.stream.poll_send_ready(cx) {
            result.map_err(io::Error::other)?;
        }
        Poll::Ready(Ok(count))
    }

    pub(crate) fn poll_flush(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.stream.poll_send_ready(cx).map_err(io::Error::other)
    }

    pub(crate) fn poll_shutdown(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if !self.finished {
            ready!(self.stream.poll_finish(cx)).map_err(io::Error::other)?;
            self.finished = true;
        }
        Poll::Ready(Ok(()))
    }

    pub(crate) fn stop(&mut self) {
        if !self.finished {
            self.stream.stop_stream(Code::H3_REQUEST_CANCELLED);
            self.finished = true;
        }
    }
}

pub(crate) struct ReceiveBody {
    pub(crate) stream: Box<RequestStream<Receive, Bytes>>,
    buffered: Bytes,
    ended: bool,
}

impl ReceiveBody {
    pub(crate) fn new(stream: RequestStream<Receive, Bytes>) -> Self {
        Self {
            stream: Box::new(stream),
            buffered: Bytes::new(),
            ended: false,
        }
    }

    pub(crate) fn poll_read(
        &mut self,
        cx: &mut Context<'_>,
        out: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if self.ended || out.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        while self.buffered.is_empty() {
            let Some(mut data) =
                ready!(self.stream.poll_recv_data(cx)).map_err(io::Error::other)?
            else {
                self.ended = true;
                return Poll::Ready(Ok(()));
            };
            self.buffered = data.copy_to_bytes(data.remaining());
        }
        let count = out.remaining().min(self.buffered.len());
        out.put_slice(&self.buffered.split_to(count));
        Poll::Ready(Ok(()))
    }

    pub(crate) fn stop(&mut self) {
        if !self.ended {
            self.stream.stop_sending(Code::H3_REQUEST_CANCELLED);
            self.ended = true;
        }
    }
}

impl Drop for ReceiveBody {
    fn drop(&mut self) {
        self.stop();
    }
}
