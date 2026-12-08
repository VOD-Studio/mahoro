//! HTTPUpgrade exposes the proxy's raw byte stream after a validated upgrade response.

use std::future::poll_fn;
use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll, ready};

use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt, ReadBuf};

use super::{HeaderBlock, WsOptions};

/// Sends the HTTPUpgrade request and waits for the server to accept it.
pub async fn connect_httpupgrade<IO: AsyncRead + AsyncWrite + Unpin>(
    io: IO,
    options: &WsOptions,
) -> io::Result<IO> {
    let mut stream = connect_httpupgrade_fast(io, options).await?;
    poll_fn(|cx| stream.poll_response(cx)).await?;
    Ok(stream.io)
}

/// Sends the request and lets the caller write proxy data while the response is pending.
pub async fn connect_httpupgrade_fast<IO: AsyncRead + AsyncWrite + Unpin>(
    mut io: IO,
    options: &WsOptions,
) -> io::Result<HttpUpgradeStream<IO>> {
    let request = options.upgrade_request(None)?;
    io.write_all(request.as_bytes()).await?;
    io.flush().await?;
    Ok(HttpUpgradeStream {
        io,
        response: Response::Waiting(HeaderBlock::default()),
    })
}

enum Response {
    Waiting(HeaderBlock),
    Accepted,
    Rejected(Arc<io::Error>),
}

/// Wraps the read side until the first HTTP response has been checked.
pub struct HttpUpgradeStream<IO> {
    io: IO,
    response: Response,
}

impl<IO: AsyncRead + Unpin> HttpUpgradeStream<IO> {
    fn poll_response(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if let Response::Waiting(head) = &mut self.response {
            let result =
                ready!(head.poll_read(&mut self.io, cx)).and_then(|()| check_response(&head.0));
            self.response = match result {
                Ok(()) => Response::Accepted,
                Err(error) => Response::Rejected(Arc::new(error)),
            };
        }
        match &self.response {
            Response::Accepted => Poll::Ready(Ok(())),
            Response::Rejected(error) => {
                Poll::Ready(Err(io::Error::new(error.kind(), Arc::clone(error))))
            }
            Response::Waiting(_) => unreachable!("response was polled above"),
        }
    }
}

fn check_response(head: &[u8]) -> io::Result<()> {
    let lines = head.iter().filter(|&&byte| byte == b'\n').count();
    let mut headers = vec![httparse::EMPTY_HEADER; lines];
    let mut response = httparse::Response::new(&mut headers);
    let state = httparse::ParserConfig::default()
        .allow_obsolete_multiline_headers_in_responses(true)
        .parse_response(&mut response, head)
        .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))?;
    let header_matches = |name: &str, value: &[u8]| {
        response
            .headers
            .iter()
            .find(|field| field.name.eq_ignore_ascii_case(name))
            .is_some_and(|field| field.value.eq_ignore_ascii_case(value))
    };
    if state.is_complete()
        && response.code == Some(101)
        && header_matches("Connection", b"upgrade")
        && header_matches("Upgrade", b"websocket")
    {
        return Ok(());
    }
    let status = head.split(|&byte| byte == b'\n').next().unwrap_or_default();
    let status = String::from_utf8_lossy(status.strip_suffix(b"\r").unwrap_or(status));
    Err(io::Error::new(
        io::ErrorKind::InvalidData,
        format!("HTTPUpgrade rejected: {status}"),
    ))
}

impl<IO: AsyncRead + Unpin> AsyncRead for HttpUpgradeStream<IO> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buffer: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if buffer.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        ready!(self.poll_response(cx))?;
        Pin::new(&mut self.io).poll_read(cx, buffer)
    }
}

impl<IO: AsyncWrite + Unpin> AsyncWrite for HttpUpgradeStream<IO> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        input: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.io).poll_write(cx, input)
    }

    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        input: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.io).poll_write_vectored(cx, input)
    }

    fn is_write_vectored(&self) -> bool {
        self.io.is_write_vectored()
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.io).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.io).poll_shutdown(cx)
    }
}

#[cfg(test)]
mod tests {
    use tokio::io::{AsyncReadExt, AsyncWriteExt, duplex};

    use super::*;

    #[tokio::test]
    async fn partial_upgrade_response_survives_a_cancelled_read() {
        let (client, mut server) = duplex(256);
        let mut stream = connect_httpupgrade_fast(client, &WsOptions::default())
            .await
            .unwrap();

        server
            .write_all(b"HTTP/1.1 101 Switching Protocols\r\nConnec")
            .await
            .unwrap();
        poll_fn(|cx| {
            let mut byte = [0];
            assert!(
                Pin::new(&mut stream)
                    .poll_read(cx, &mut ReadBuf::new(&mut byte))
                    .is_pending()
            );
            Poll::Ready(())
        })
        .await;
        server
            .write_all(b"tion: UpGrAdE\r\nUPGRADE: WebSocket\r\n\r\ndata")
            .await
            .unwrap();
        let mut data = [0; 4];
        stream.read_exact(&mut data).await.unwrap();
        assert_eq!(&data, b"data");
    }

    #[tokio::test]
    async fn rejected_upgrade_remains_an_error_on_later_reads() {
        let (client, mut server) = duplex(256);
        let mut stream = connect_httpupgrade_fast(client, &WsOptions::default())
            .await
            .unwrap();
        server
            .write_all(b"HTTP/1.1 403 Forbidden\r\nContent-Length: 4\r\n\r\ndata")
            .await
            .unwrap();

        for _ in 0..2 {
            let error = stream.read_u8().await.unwrap_err();
            assert_eq!(error.kind(), io::ErrorKind::InvalidData);
            assert!(error.to_string().contains("403 Forbidden"));
        }
    }
}
