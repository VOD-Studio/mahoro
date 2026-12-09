use std::future::{Future, poll_fn};
use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll, ready};

use quinn_jls::{RecvStream, SendStream, VarInt};
use quinn_proto_jls::coding::Codec;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, ReadBuf};

use super::client::{Session, padding};

const TCP_REQUEST: VarInt = VarInt::from_u32(0x401);
const MAX_ADDRESS: usize = 2048;
const MAX_MESSAGE: u64 = 2048;
const MAX_PADDING: u64 = 4096;

pub(super) fn request(target: &str) -> io::Result<Vec<u8>> {
    if target.is_empty() || target.len() > MAX_ADDRESS {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid Hysteria 2 TCP target length",
        ));
    }
    let padding = padding(64..512);
    let mut request = Vec::with_capacity(6 + target.len() + padding.len());
    TCP_REQUEST.encode(&mut request);
    VarInt::from_u32(target.len() as u32).encode(&mut request);
    request.extend_from_slice(target.as_bytes());
    VarInt::from_u32(padding.len() as u32).encode(&mut request);
    request.extend_from_slice(padding.as_bytes());
    Ok(request)
}

async fn response(receive: &mut (impl AsyncRead + Unpin)) -> io::Result<()> {
    let status = receive.read_u8().await?;
    let message = read_field(receive, MAX_MESSAGE, "message").await?;
    read_field(receive, MAX_PADDING, "padding").await?;
    if status != 0 {
        return Err(io::Error::new(
            io::ErrorKind::ConnectionRefused,
            String::from_utf8_lossy(&message).into_owned(),
        ));
    }
    Ok(())
}

async fn read_field(
    receive: &mut (impl AsyncRead + Unpin),
    max_len: u64,
    field: &str,
) -> io::Result<Vec<u8>> {
    let first = receive.read_u8().await?;
    let mut encoded = [first; VarInt::MAX_SIZE];
    let len = 1 << (first >> 6);
    receive.read_exact(&mut encoded[1..len]).await?;
    let len = VarInt::decode(&mut &encoded[..len])
        .expect("complete QUIC varint")
        .into_inner();
    if len > max_len {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("invalid Hysteria 2 TCP {field} length"),
        ));
    }
    let mut bytes = vec![0; len as usize];
    receive.read_exact(&mut bytes).await?;
    Ok(bytes)
}

/// A bidirectional TCP tunnel on an established Hysteria 2 session.
pub struct Stream {
    _session: Arc<Session>,
    send: SendStream,
    receive: Response,
}

type PendingResponse = Pin<Box<dyn Future<Output = io::Result<RecvStream>> + Send>>;

enum Response {
    Pending(PendingResponse),
    Ready(RecvStream),
    Failed,
}

impl Stream {
    pub(super) async fn open(
        session: Arc<Session>,
        mut send: SendStream,
        mut receive: RecvStream,
        request: &[u8],
    ) -> io::Result<Self> {
        send.write_all(request).await.map_err(io::Error::other)?;
        Ok(Self {
            _session: session,
            send,
            receive: Response::Pending(Box::pin(async move {
                response(&mut receive).await?;
                Ok(receive)
            })),
        })
    }

    pub(super) async fn await_response(&mut self) -> io::Result<()> {
        poll_fn(|cx| self.poll_response(cx)).await
    }

    fn poll_response(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match &mut self.receive {
            Response::Pending(response) => match ready!(response.as_mut().poll(cx)) {
                Ok(receive) => self.receive = Response::Ready(receive),
                Err(error) => {
                    self.receive = Response::Failed;
                    let _ = self.send.finish();
                    return Poll::Ready(Err(error));
                }
            },
            Response::Failed => return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into())),
            Response::Ready(_) => {}
        }
        Poll::Ready(Ok(()))
    }
}

impl AsyncRead for Stream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buffer: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let stream = self.get_mut();
        if buffer.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        ready!(stream.poll_response(cx))?;
        let Response::Ready(receive) = &mut stream.receive else {
            unreachable!("response is ready");
        };
        Pin::new(receive).poll_read(cx, buffer)
    }
}

impl AsyncWrite for Stream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<io::Result<usize>> {
        AsyncWrite::poll_write(Pin::new(&mut self.get_mut().send), cx, bytes)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().send).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().send).poll_shutdown(cx)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn response_parses_bounded_fields_without_consuming_payload() {
        let mut wire = vec![0];
        VarInt::from_u32(0).encode(&mut wire);
        VarInt::from_u32(MAX_PADDING as u32).encode(&mut wire);
        wire.resize(wire.len() + MAX_PADDING as usize, 1);
        wire.extend_from_slice(b"payload");
        let mut input = wire.as_slice();
        response(&mut input).await.unwrap();
        assert_eq!(input, b"payload");

        for (message, padding) in [(MAX_MESSAGE + 1, None), (0, Some(MAX_PADDING + 1))] {
            let mut wire = vec![0];
            VarInt::try_from(message).unwrap().encode(&mut wire);
            if let Some(padding) = padding {
                VarInt::try_from(padding).unwrap().encode(&mut wire);
            }
            let error = response(&mut wire.as_slice()).await.unwrap_err();
            assert_eq!(error.kind(), io::ErrorKind::InvalidData);
        }
    }
}
