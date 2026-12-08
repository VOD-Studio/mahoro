//! Defers upgrade until the first proxy write supplies bytes for the request.

use std::io;
use std::pin::Pin;
use std::task::{Context, Poll, Waker, ready};

use mahoro_transport::ws::{WsOptions, connect_httpupgrade, connect_httpupgrade_fast, connect_ws};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

use crate::adapter::{BoxFuture, BoxedStream};

pub(super) async fn connect(
    stream: BoxedStream,
    options: &WsOptions,
    raw: bool,
) -> io::Result<BoxedStream> {
    if !raw {
        return Ok(Box::new(connect_ws(stream, options).await?));
    }
    if options.httpupgrade_fast_open {
        return Ok(Box::new(connect_httpupgrade_fast(stream, options).await?));
    }
    connect_httpupgrade(stream, options).await
}

enum State {
    Waiting {
        stream: BoxedStream,
        options: WsOptions,
        raw: bool,
    },
    Upgrading(BoxFuture<'static, io::Result<BoxedStream>>),
    Open(BoxedStream),
    Closed,
}

pub(super) struct EarlyWebSocket {
    state: State,
    reader: Option<Waker>,
    writer: Option<Waker>,
}

impl EarlyWebSocket {
    pub(super) fn new(stream: BoxedStream, options: WsOptions, raw: bool) -> Self {
        Self {
            state: State::Waiting {
                stream,
                options,
                raw,
            },
            reader: None,
            writer: None,
        }
    }

    fn wake_both(&mut self) {
        for waiter in [&mut self.reader, &mut self.writer] {
            if let Some(waker) = waiter.take() {
                waker.wake();
            }
        }
    }

    fn poll_open(
        &mut self,
        cx: &mut Context<'_>,
        reading: bool,
    ) -> Poll<io::Result<&mut BoxedStream>> {
        if let State::Upgrading(upgrade) = &mut self.state {
            match upgrade.as_mut().poll(cx) {
                Poll::Pending => {
                    if reading {
                        &mut self.reader
                    } else {
                        &mut self.writer
                    }
                    .replace(cx.waker().clone());
                    return Poll::Pending;
                }
                Poll::Ready(result) => {
                    self.wake_both();
                    self.state = State::Closed;
                    self.state = State::Open(result?);
                }
            }
        }
        match &mut self.state {
            State::Open(stream) => Poll::Ready(Ok(stream)),
            State::Waiting { .. } => {
                self.reader = Some(cx.waker().clone());
                Poll::Pending
            }
            State::Closed => Poll::Ready(Err(io::ErrorKind::BrokenPipe.into())),
            State::Upgrading(_) => unreachable!("upgrade was polled above"),
        }
    }
}

impl AsyncRead for EarlyWebSocket {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buffer: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if buffer.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        Pin::new(ready!(self.poll_open(cx, true))?).poll_read(cx, buffer)
    }
}

impl AsyncWrite for EarlyWebSocket {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        if matches!(self.state, State::Waiting { .. }) {
            if data.is_empty() {
                return Poll::Ready(Ok(0));
            }
            let State::Waiting {
                stream,
                mut options,
                raw,
            } = std::mem::replace(&mut self.state, State::Closed)
            else {
                unreachable!("first write was checked above");
            };
            let count = data.len().min(options.max_early_data);
            options.early_data = data[..count].to_vec();
            self.state = State::Upgrading(Box::pin(
                async move { connect(stream, &options, raw).await },
            ));
            if let Some(reader) = self.reader.take() {
                reader.wake();
            }
            // The handshake owns this prefix. Flush, further writes, or a read drive it to completion.
            let _ = self.poll_open(cx, false)?;
            return Poll::Ready(Ok(count));
        }
        Pin::new(ready!(self.poll_open(cx, false))?).poll_write(cx, data)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if let State::Waiting { stream, .. } = &mut self.state {
            return Pin::new(stream).poll_flush(cx);
        }
        Pin::new(ready!(self.poll_open(cx, false))?).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match &mut self.state {
            State::Waiting { stream, .. } => {
                let result = ready!(Pin::new(stream).poll_shutdown(cx));
                self.state = State::Closed;
                self.wake_both();
                Poll::Ready(result)
            }
            State::Closed => Poll::Ready(Ok(())),
            _ => Pin::new(ready!(self.poll_open(cx, false))?).poll_shutdown(cx),
        }
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use tokio::io::{AsyncReadExt, AsyncWriteExt, duplex, split};

    use super::*;

    #[tokio::test]
    async fn read_drives_upgrade_when_the_first_write_fits_entirely_in_the_request() {
        let (stream, mut peer) = duplex(32);
        let options = WsOptions {
            max_early_data: 8,
            early_data_header: Some("X-Early-Data".to_owned()),
            ..WsOptions::default()
        };
        let (mut reader, mut writer) = split(EarlyWebSocket::new(Box::new(stream), options, true));
        tokio::time::timeout(Duration::from_secs(2), async {
            tokio::join!(
                async {
                    let mut output = [0; 3];
                    reader.read_exact(&mut output).await.unwrap();
                    assert_eq!(&output, b"xyz");
                },
                async { writer.write_all(b"ab").await.unwrap() },
                async {
                    let mut request = Vec::new();
                    while !request.ends_with(b"\r\n\r\n") {
                        request.push(peer.read_u8().await.unwrap());
                    }
                    assert!(String::from_utf8(request).unwrap().contains("X-Early-Data: YWI\r\n"));
                    peer.write_all(b"HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\nxyz")
                        .await.unwrap();
                },
            );
        }).await.unwrap();
    }
}
