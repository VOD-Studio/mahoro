//! Connects HTTP/3 to the same Quinn variant as the proxy streams.

use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll, ready};

use bytes::{Buf, Bytes};
use h3::error::Code;
use h3::quic::{self, ConnectionErrorIncoming, StreamErrorIncoming, StreamId, WriteBuf};
use quinn_jls::{
    Connection, ConnectionError, ReadError, RecvStream, SendStream, VarInt, WriteError,
};
use tokio::sync::mpsc;

type Bi = (SendStream, RecvStream);
type Pending<T> = Option<Pin<Box<dyn Future<Output = Result<T, ConnectionError>> + Send>>>;

pub struct Http3Connection {
    accept_uni: Pending<RecvStream>,
    accept_bi: Pending<Bi>,
    routed_bi: Option<mpsc::Receiver<Bidi>>,
    open: Open,
}

impl Http3Connection {
    pub fn new(connection: Connection) -> Self {
        Self {
            accept_uni: None,
            accept_bi: None,
            routed_bi: None,
            open: Open::new(connection),
        }
    }

    pub(crate) fn server(connection: Connection, routed_bi: mpsc::Receiver<Bidi>) -> Self {
        Self {
            routed_bi: Some(routed_bi),
            ..Self::new(connection)
        }
    }
}

pub struct Open {
    connection: Connection,
    uni: Pending<SendStream>,
    bi: Pending<Bi>,
}

impl Clone for Open {
    fn clone(&self) -> Self {
        Self::new(self.connection.clone())
    }
}

impl Open {
    fn new(connection: Connection) -> Self {
        Self {
            connection,
            uni: None,
            bi: None,
        }
    }
}

fn poll_stream<T>(
    cx: &mut Context<'_>,
    pending: &mut Pending<T>,
    start: impl FnOnce() -> Pin<Box<dyn Future<Output = Result<T, ConnectionError>> + Send>>,
) -> Poll<Result<T, ConnectionError>> {
    let result = ready!(pending.get_or_insert_with(start).as_mut().poll(cx));
    *pending = None;
    Poll::Ready(result)
}

impl quic::Connection<Bytes> for Http3Connection {
    type RecvStream = Receive;
    type OpenStreams = Open;

    fn poll_accept_recv(
        &mut self,
        cx: &mut Context<'_>,
    ) -> Poll<Result<Receive, ConnectionErrorIncoming>> {
        let stream = ready!(poll_stream(cx, &mut self.accept_uni, || {
            let connection = self.open.connection.clone();
            Box::pin(async move { connection.accept_uni().await })
        }))
        .map_err(connection_error)?;
        Poll::Ready(Ok(stream.into()))
    }

    fn poll_accept_bidi(
        &mut self,
        cx: &mut Context<'_>,
    ) -> Poll<Result<Bidi, ConnectionErrorIncoming>> {
        if let Some(routed) = &mut self.routed_bi {
            return Poll::Ready(ready!(routed.poll_recv(cx)).ok_or_else(|| {
                self.open.connection.close_reason().map_or_else(
                    || {
                        ConnectionErrorIncoming::InternalError(
                            "HTTP/3 stream dispatcher stopped".into(),
                        )
                    },
                    connection_error,
                )
            }));
        }
        let streams = ready!(poll_stream(cx, &mut self.accept_bi, || {
            let connection = self.open.connection.clone();
            Box::pin(async move { connection.accept_bi().await })
        }))
        .map_err(connection_error)?;
        Poll::Ready(Ok(Bidi::from(streams)))
    }

    fn opener(&self) -> Open {
        Open::new(self.open.connection.clone())
    }
}

impl quic::OpenStreams<Bytes> for Http3Connection {
    type BidiStream = Bidi;
    type SendStream = Transmit;

    fn poll_open_bidi(&mut self, cx: &mut Context<'_>) -> Poll<Result<Bidi, StreamErrorIncoming>> {
        self.open.poll_open_bidi(cx)
    }

    fn poll_open_send(
        &mut self,
        cx: &mut Context<'_>,
    ) -> Poll<Result<Transmit, StreamErrorIncoming>> {
        self.open.poll_open_send(cx)
    }

    fn close(&mut self, code: Code, reason: &[u8]) {
        self.open.close(code, reason);
    }
}

impl quic::OpenStreams<Bytes> for Open {
    type BidiStream = Bidi;
    type SendStream = Transmit;

    fn poll_open_bidi(&mut self, cx: &mut Context<'_>) -> Poll<Result<Bidi, StreamErrorIncoming>> {
        let streams = ready!(poll_stream(cx, &mut self.bi, || {
            let connection = self.connection.clone();
            Box::pin(async move { connection.open_bi().await })
        }))
        .map_err(stream_connection_error)?;
        Poll::Ready(Ok(Bidi::from(streams)))
    }

    fn poll_open_send(
        &mut self,
        cx: &mut Context<'_>,
    ) -> Poll<Result<Transmit, StreamErrorIncoming>> {
        let stream = ready!(poll_stream(cx, &mut self.uni, || {
            let connection = self.connection.clone();
            Box::pin(async move { connection.open_uni().await })
        }))
        .map_err(stream_connection_error)?;
        Poll::Ready(Ok(Transmit::new(stream)))
    }

    fn close(&mut self, code: Code, reason: &[u8]) {
        self.connection.close(varint(code.value()), reason);
    }
}

pub struct Transmit {
    stream: SendStream,
    data: Option<WriteBuf<Bytes>>,
}

impl Transmit {
    fn new(stream: SendStream) -> Self {
        Self { stream, data: None }
    }
}

impl quic::SendStream<Bytes> for Transmit {
    fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), StreamErrorIncoming>> {
        if let Some(data) = self.data.as_mut() {
            while data.has_remaining() {
                let written = ready!(Pin::new(&mut self.stream).poll_write(cx, data.chunk()))
                    .map_err(|error| match error {
                        WriteError::ConnectionLost(error) => stream_connection_error(error),
                        WriteError::Stopped(code) => terminated(code),
                        error => StreamErrorIncoming::Unknown(Box::new(error)),
                    })?;
                data.advance(written);
            }
            self.data = None;
        }
        Poll::Ready(Ok(()))
    }

    fn send_data<T: Into<WriteBuf<Bytes>>>(&mut self, data: T) -> Result<(), StreamErrorIncoming> {
        if self.data.is_some() {
            return Err(StreamErrorIncoming::Unknown(Box::new(
                std::io::Error::other("HTTP/3 write attempted before the pending frame was sent"),
            )));
        }
        self.data = Some(data.into());
        Ok(())
    }

    fn poll_finish(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), StreamErrorIncoming>> {
        ready!(self.poll_ready(cx))?;
        Poll::Ready(
            self.stream
                .finish()
                .map_err(|error| StreamErrorIncoming::Unknown(Box::new(error))),
        )
    }

    fn reset(&mut self, code: u64) {
        let _ = self.stream.reset(varint(code));
    }

    fn send_id(&self) -> StreamId {
        stream_id(self.stream.id())
    }
}

pub struct Receive {
    stream: RecvStream,
    prefix: Option<Bytes>,
}

impl From<RecvStream> for Receive {
    fn from(stream: RecvStream) -> Self {
        Self {
            stream,
            prefix: None,
        }
    }
}

impl quic::RecvStream for Receive {
    type Buf = Bytes;

    fn poll_data(
        &mut self,
        cx: &mut Context<'_>,
    ) -> Poll<Result<Option<Bytes>, StreamErrorIncoming>> {
        if let Some(prefix) = self.prefix.take() {
            return Poll::Ready(Ok(Some(prefix)));
        }
        let mut buffer = [0; 4096];
        let n = ready!(self.stream.poll_read(cx, &mut buffer)).map_err(|error| match error {
            ReadError::ConnectionLost(error) => stream_connection_error(error),
            ReadError::Reset(code) => terminated(code),
            error => StreamErrorIncoming::Unknown(Box::new(error)),
        })?;
        Poll::Ready(Ok((n != 0).then(|| Bytes::copy_from_slice(&buffer[..n]))))
    }

    fn stop_sending(&mut self, code: u64) {
        let _ = self.stream.stop(varint(code));
    }

    fn recv_id(&self) -> StreamId {
        stream_id(self.stream.id())
    }
}

pub struct Bidi(Transmit, Receive);

impl From<Bi> for Bidi {
    fn from((send, receive): Bi) -> Self {
        Self(Transmit::new(send), receive.into())
    }
}

impl Bidi {
    pub(crate) fn with_prefix(send: SendStream, stream: RecvStream, prefix: Bytes) -> Self {
        Self(
            Transmit::new(send),
            Receive {
                stream,
                prefix: Some(prefix),
            },
        )
    }
}

impl quic::BidiStream<Bytes> for Bidi {
    type SendStream = Transmit;
    type RecvStream = Receive;

    fn split(self) -> (Transmit, Receive) {
        (self.0, self.1)
    }
}

impl quic::SendStream<Bytes> for Bidi {
    fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), StreamErrorIncoming>> {
        self.0.poll_ready(cx)
    }

    fn send_data<T: Into<WriteBuf<Bytes>>>(&mut self, data: T) -> Result<(), StreamErrorIncoming> {
        self.0.send_data(data)
    }

    fn poll_finish(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), StreamErrorIncoming>> {
        self.0.poll_finish(cx)
    }

    fn reset(&mut self, code: u64) {
        self.0.reset(code);
    }

    fn send_id(&self) -> StreamId {
        self.0.send_id()
    }
}

impl quic::RecvStream for Bidi {
    type Buf = Bytes;

    fn poll_data(
        &mut self,
        cx: &mut Context<'_>,
    ) -> Poll<Result<Option<Bytes>, StreamErrorIncoming>> {
        self.1.poll_data(cx)
    }

    fn stop_sending(&mut self, code: u64) {
        self.1.stop_sending(code);
    }

    fn recv_id(&self) -> StreamId {
        self.1.recv_id()
    }
}

fn stream_id(id: quinn_jls::StreamId) -> StreamId {
    StreamId::try_from(u64::from(id)).expect("Quinn stream IDs are valid QUIC stream IDs")
}

fn varint(raw: u64) -> VarInt {
    VarInt::try_from(raw).unwrap_or(VarInt::MAX)
}

fn connection_error(error: ConnectionError) -> ConnectionErrorIncoming {
    match error {
        ConnectionError::ApplicationClosed(close) => ConnectionErrorIncoming::ApplicationClose {
            error_code: close.error_code.into_inner(),
        },
        ConnectionError::ConnectionClosed(close) => ConnectionErrorIncoming::ConnectionClosed {
            error_code: close.error_code.into(),
        },
        ConnectionError::TimedOut => ConnectionErrorIncoming::Timeout,
        error => ConnectionErrorIncoming::Undefined(Arc::new(error)),
    }
}

fn stream_connection_error(error: ConnectionError) -> StreamErrorIncoming {
    StreamErrorIncoming::ConnectionErrorIncoming {
        connection_error: connection_error(error),
    }
}

fn terminated(code: VarInt) -> StreamErrorIncoming {
    StreamErrorIncoming::StreamTerminated {
        error_code: code.into_inner(),
    }
}
