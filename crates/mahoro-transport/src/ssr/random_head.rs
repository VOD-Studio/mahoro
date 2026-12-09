//! ShadowsocksR Random Head exchange before the encrypted TCP stream.

use std::io;

use rand::RngExt;
use tokio::io::AsyncWrite;

use super::exchange::Reply;
pub use super::exchange::ReplyStream as RandomHeadStream;

pub async fn connect<IO: AsyncWrite + Unpin>(io: IO) -> io::Result<RandomHeadStream<IO>> {
    let mut header = [0; 103];
    let length = {
        let mut random = rand::rng();
        let length = random.random_range(4..=99);
        random.fill(&mut header[..length]);
        length
    };
    let checksum = !crc32fast::hash(&header[..length]);
    header[length..length + 4].copy_from_slice(&checksum.to_le_bytes());
    super::exchange::connect(io, &header[..length + 4], Reply::RandomHead).await
}

#[cfg(test)]
mod tests {
    use std::pin::Pin;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::task::{Context, Wake, Waker};
    use std::time::Duration;

    use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};

    use super::*;
    use crate::ssr::exchange::MAX_QUEUED;

    #[derive(Default)]
    struct WakeFlag(AtomicBool);

    impl Wake for WakeFlag {
        fn wake(self: Arc<Self>) {
            self.0.store(true, Ordering::Relaxed);
        }
    }

    #[tokio::test]
    async fn cancelled_writer_leaves_the_reader_registered_for_the_reply() {
        let (client, mut server) = tokio::io::duplex(128);
        let mut client = connect(client).await.unwrap();
        assert!(server.read(&mut [0; 103]).await.unwrap() >= 8);
        client.write_all(&vec![0; MAX_QUEUED]).await.unwrap();
        let (mut reader, mut writer) = tokio::io::split(client);

        let reader_woken = Arc::new(WakeFlag::default());
        let reader_waker = Waker::from(reader_woken.clone());
        assert!(
            Pin::new(&mut reader)
                .poll_read(
                    &mut Context::from_waker(&reader_waker),
                    &mut ReadBuf::new(&mut [0; 8]),
                )
                .is_pending()
        );
        assert!(
            Pin::new(&mut writer)
                .poll_write(&mut Context::from_waker(Waker::noop()), b"next write")
                .is_pending()
        );
        server.write_all(b"cover reply").await.unwrap();
        assert!(reader_woken.0.load(Ordering::Relaxed));
    }

    #[tokio::test]
    async fn releases_queued_bytes_and_half_closes_with_only_a_writer_waiting() {
        tokio::time::timeout(Duration::from_secs(3), async {
            let (client, mut server) = tokio::io::duplex(128);
            let mut client = connect(client).await.unwrap();
            let mut header = [0; 103];
            let len = server.read(&mut header).await.unwrap();
            assert!((8..=103).contains(&len));
            let (random, checksum) = header[..len].split_at(len - 4);
            assert_eq!((!crc32fast::hash(random)).to_le_bytes(), checksum);

            let queued = vec![0xa5; MAX_QUEUED];
            client.write_all(&queued).await.unwrap();
            client.flush().await.unwrap();

            let client_side = async {
                client.write_all(b"tail").await.unwrap();
                client.shutdown().await.unwrap();
                let mut reply = Vec::new();
                client.read_to_end(&mut reply).await.unwrap();
                assert_eq!(reply, b"application reply");
            };
            let server_side = async {
                server.write_all(b"discarded cover reply").await.unwrap();
                let mut data = Vec::new();
                server.read_to_end(&mut data).await.unwrap();
                assert_eq!(&data[..MAX_QUEUED], queued);
                assert_eq!(&data[MAX_QUEUED..], b"tail");
                server.write_all(b"application reply").await.unwrap();
                server.shutdown().await.unwrap();
            };
            tokio::join!(client_side, server_side);
        })
        .await
        .expect("Random Head queued write and shutdown finish");
    }
}
