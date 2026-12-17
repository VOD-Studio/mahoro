use std::future::{Future, poll_fn};
use std::io;
use std::pin::{Pin, pin};
use std::task::{Context, Poll};
use std::time::Duration;

use mahoro_kcptun_snappy::{Encoder, SnappyIo};
use tokio::io::{AsyncReadExt, AsyncWrite, AsyncWriteExt, DuplexStream};
use tokio::time::timeout;

const TEST_TIMEOUT: Duration = Duration::from_secs(5);

async fn suspend(future: impl Future) {
    let mut future = pin!(future);
    poll_fn(|cx| {
        assert!(future.as_mut().poll(cx).is_pending());
        Poll::Ready(())
    })
    .await;
}

#[tokio::test]
async fn preserves_write_boundaries_and_reads_fragmented_frames() {
    timeout(TEST_TIMEOUT, async {
        let first = b"short";
        let second = [73; 65_537];
        let mut encoder = Encoder::default();
        let mut first_wire = Vec::new();
        let mut second_wire = Vec::new();
        encoder.encode_write(first, &mut first_wire);
        encoder.encode_write(&second, &mut second_wire);
        let (carrier, mut wire) = tokio::io::duplex(13);
        let mut stream = SnappyIo::new(carrier);
        assert_eq!(stream.write(&[]).await.unwrap(), 0);
        stream.flush().await.unwrap();
        suspend(wire.read_u8()).await;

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

        assert_eq!(stream.write(first).await.unwrap(), first.len());
        stream.flush().await.unwrap();
        assert_eq!(stream.write(&second).await.unwrap(), second.len());
        stream.flush().await.unwrap();
        let mut received = Vec::new();
        stream.read_to_end(&mut received).await.unwrap();
        assert_eq!(&received[..first.len()], first);
        assert_eq!(&received[first.len()..], &second);
        peer.await.unwrap();
    })
    .await
    .expect("Snappy wire round trip stalled");
}

#[tokio::test]
async fn canceled_write_flush_and_draining_shutdown_preserve_pending_wire_bytes() {
    timeout(TEST_TIMEOUT, async {
        let first = b"first";
        let second = b"second";
        let (carrier, mut wire) = tokio::io::duplex(7);
        let mut stream = SnappyIo::new(carrier);
        stream.write_all(first).await.unwrap();
        suspend(stream.write(b"discard this canceled write")).await;
        suspend(stream.flush()).await;
        suspend(stream.shutdown()).await;

        let mut captured = Vec::new();
        tokio::try_join!(
            async {
                stream.write_all(second).await?;
                stream.shutdown().await
            },
            wire.read_to_end(&mut captured),
        )
        .unwrap();
        let mut expected = Vec::new();
        let mut encoder = Encoder::default();
        encoder.encode_write(first, &mut expected);
        encoder.encode_write(second, &mut expected);
        assert_eq!(captured, expected);
        stream.shutdown().await.unwrap();
        assert_eq!(
            stream.write(b"late").await.unwrap_err().kind(),
            io::ErrorKind::BrokenPipe
        );
    })
    .await
    .expect("Snappy shutdown retry did not deliver the accepted writes");
}

#[tokio::test]
async fn canceled_read_preserves_a_partial_chunk_header() {
    timeout(TEST_TIMEOUT, async {
        let payload = b"continued after cancellation";
        let mut encoded = Vec::new();
        Encoder::default().encode_write(payload, &mut encoded);
        let (carrier, mut wire) = tokio::io::duplex(64);
        let mut stream = SnappyIo::new(carrier);
        let (partial, rest) = encoded.split_at(12);
        wire.write_all(partial).await.unwrap();
        suspend(stream.read_u8()).await;
        wire.write_all(rest).await.unwrap();
        wire.shutdown().await.unwrap();

        let mut received = Vec::new();
        stream.read_to_end(&mut received).await.unwrap();
        assert_eq!(received, payload);
    })
    .await
    .expect("Snappy read retry lost a buffered wire fragment");
}

struct PendingShutdown {
    inner: DuplexStream,
    started: bool,
}

impl AsyncWrite for PendingShutdown {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        input: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, input)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if !self.started {
            self.started = true;
            cx.waker().wake_by_ref();
            return Poll::Pending;
        }
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

#[tokio::test]
async fn canceled_carrier_shutdown_rejects_new_writes_but_can_resume() {
    timeout(TEST_TIMEOUT, async {
        let (inner, mut wire) = tokio::io::duplex(64);
        let mut stream = SnappyIo::new(PendingShutdown {
            inner,
            started: false,
        });
        let payload = b"final bytes";
        stream.write_all(payload).await.unwrap();
        suspend(stream.shutdown()).await;
        assert_eq!(
            stream.write(b"late").await.unwrap_err().kind(),
            io::ErrorKind::BrokenPipe
        );
        stream.shutdown().await.unwrap();

        let mut received = Vec::new();
        wire.read_to_end(&mut received).await.unwrap();
        let mut expected = Vec::new();
        Encoder::default().encode_write(payload, &mut expected);
        assert_eq!(received, expected);
    })
    .await
    .expect("Snappy adapter could not finish the carrier shutdown");
}
