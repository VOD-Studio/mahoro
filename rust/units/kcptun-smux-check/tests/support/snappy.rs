use std::io;
use std::pin::Pin;
use std::task::{Context, Poll, ready};

use kcptun_snappy_rs::{Decoder, Encoder};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

pub struct SnappyIo<IO> {
    inner: IO,
    encoder: Encoder,
    decoder: Decoder,
    incoming: Vec<u8>,
    decoded: Vec<u8>,
    read_offset: usize,
    outgoing: Vec<u8>,
    write_offset: usize,
}

impl<IO> SnappyIo<IO> {
    pub fn new(inner: IO) -> Self {
        Self {
            inner,
            encoder: Encoder::default(),
            decoder: Decoder::default(),
            incoming: Vec::new(),
            decoded: Vec::new(),
            read_offset: 0,
            outgoing: Vec::new(),
            write_offset: 0,
        }
    }
}

impl<IO: AsyncRead + Unpin> AsyncRead for SnappyIo<IO> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        output: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if output.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        let this = self.get_mut();
        loop {
            let decoded = &this.decoded[this.read_offset..];
            if !decoded.is_empty() {
                let size = decoded.len().min(output.remaining());
                output.put_slice(&decoded[..size]);
                this.read_offset += size;
                return Poll::Ready(Ok(()));
            }
            this.decoded.clear();
            this.read_offset = 0;

            let mut wire = this.incoming.as_slice();
            if this
                .decoder
                .decode_chunk(&mut wire, &mut this.decoded)
                .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))?
            {
                let consumed = this.incoming.len() - wire.len();
                this.incoming.drain(..consumed);
                continue;
            }

            let mut buffer = [0; 8192];
            let mut read = ReadBuf::new(&mut buffer);
            ready!(Pin::new(&mut this.inner).poll_read(cx, &mut read))?;
            if read.filled().is_empty() {
                return Poll::Ready(if this.incoming.is_empty() {
                    Ok(())
                } else {
                    Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "incomplete Snappy frame",
                    ))
                });
            }
            this.incoming.extend_from_slice(read.filled());
        }
    }
}

impl<IO: AsyncWrite + Unpin> SnappyIo<IO> {
    fn poll_drain(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        while self.write_offset < self.outgoing.len() {
            let size = ready!(
                Pin::new(&mut self.inner).poll_write(cx, &self.outgoing[self.write_offset..])
            )?;
            if size == 0 {
                return Poll::Ready(Err(io::ErrorKind::WriteZero.into()));
            }
            self.write_offset += size;
        }
        self.outgoing.clear();
        self.write_offset = 0;
        Poll::Ready(Ok(()))
    }
}

impl<IO: AsyncWrite + Unpin> AsyncWrite for SnappyIo<IO> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        input: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        ready!(this.poll_drain(cx))?;
        this.encoder.encode_write(input, &mut this.outgoing);
        Poll::Ready(Ok(input.len()))
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        ready!(this.poll_drain(cx))?;
        Pin::new(&mut this.inner).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        ready!(this.poll_drain(cx))?;
        Pin::new(&mut this.inner).poll_shutdown(cx)
    }
}

#[tokio::test]
async fn preserves_write_boundaries_and_reads_fragmented_frames() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let first = b"short";
    let second = [73; 321];
    let mut encoder = Encoder::default();
    let mut first_wire = Vec::new();
    let mut second_wire = Vec::new();
    encoder.encode_write(first, &mut first_wire);
    encoder.encode_write(&second, &mut second_wire);
    let (stream, mut wire) = tokio::io::duplex(13);
    let peer = tokio::spawn(async move {
        let mut capture = vec![0; first_wire.len()];
        wire.read_exact(&mut capture).await.unwrap();
        assert_eq!(capture, first_wire);
        capture.resize(second_wire.len(), 0);
        wire.read_exact(&mut capture).await.unwrap();
        assert_eq!(capture, second_wire);
        for piece in first_wire.iter().chain(&second_wire) {
            wire.write_all(&[*piece]).await.unwrap();
        }
        wire.shutdown().await.unwrap();
    });

    let mut stream = SnappyIo::new(stream);
    stream.write_all(first).await.unwrap();
    stream.flush().await.unwrap();
    stream.write_all(&second).await.unwrap();
    stream.flush().await.unwrap();
    let mut received = Vec::new();
    stream.read_to_end(&mut received).await.unwrap();
    assert_eq!(&received[..first.len()], first);
    assert_eq!(&received[first.len()..], &second);
    peer.await.unwrap();
}
