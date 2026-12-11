use super::*;

use tokio::io::duplex;
use tokio::task::JoinSet;
use tokio::time::{advance, timeout};

async fn write_frame(io: &mut (impl AsyncWrite + Unpin), command: u8, id: u32, data: &[u8]) {
    let mut wire = Vec::new();
    append_header(&mut wire, command, id, data.len());
    wire.extend_from_slice(data);
    io.write_all(&wire).await.unwrap();
}

async fn read_frame(io: &mut (impl AsyncRead + Unpin), command: u8, id: u32, data: &[u8]) {
    let frame = Frame::read(io).await.unwrap().unwrap();
    assert_eq!(
        (frame.command, frame.id, &frame.payload[..]),
        (command, id, data)
    );
}

#[tokio::test]
async fn opens_writes_and_half_closes_with_pinned_wire_bytes() {
    // Recorded from pinned Go NewClientSession over net.Pipe. A CLOSE only ends writing.
    let expected = concat!(
        "010000000100000007017f0000010050",
        "02000000010000000772657175657374",
        "030000000100000000",
        "010000000200000000",
    );
    let (carrier, mut peer) = duplex(8);
    let session = Session::client(carrier);
    let send = tokio::spawn(async move {
        let mut stream = session
            .open(Bytes::from_static(b"\x01\x7f\0\0\x01\0\x50"))
            .await
            .unwrap();
        stream.write_all(b"request").await.unwrap();
        stream.shutdown().await.unwrap();
        let _other = session.open(Bytes::new()).await.unwrap();
    });
    let mut received = vec![0; expected.len() / 2];
    timeout(Duration::from_secs(2), peer.read_exact(&mut received))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(hex::encode(received), expected);
    send.await.unwrap();
}

#[tokio::test(start_paused = true)]
async fn idle_data_keepalive_and_ping_pong_match_pinned_frames() {
    let (carrier, mut peer) = duplex(128);
    let session = Session::server(carrier);
    tokio::task::yield_now().await;
    advance(KEEPALIVE).await;
    read_frame(&mut peer, DATA, 0, b"").await;
    write_frame(&mut peer, PING, 0, b"").await;
    read_frame(&mut peer, PONG, 0, b"").await;
    write_frame(&mut peer, PONG, 0, b"").await;
    advance(KEEPALIVE).await;
    let mut byte = [0];
    assert!(
        timeout(Duration::from_secs(1), peer.read_exact(&mut byte))
            .await
            .is_err()
    );
    advance(KEEPALIVE).await;
    read_frame(&mut peer, DATA, 0, b"").await;
    assert!(!session.is_closed());
}

#[tokio::test]
async fn half_close_preserves_response_and_close_read_keeps_write_open() {
    timeout(Duration::from_secs(2), async {
        let (a, b) = duplex(8);
        let (client, server) = (Session::client(a), Session::server(b));
        let mut stream = client.open(Bytes::from_static(b"target")).await.unwrap();
        let (mut accepted, target) = server.accept().await.unwrap();
        assert_eq!(target, "target");
        let send = async {
            stream.write_all(b"request").await.unwrap();
            stream.shutdown().await.unwrap();
            let mut response = Vec::new();
            stream.read_to_end(&mut response).await.unwrap();
            assert_eq!(response, b"response");
        };
        let receive = async {
            let mut request = Vec::new();
            accepted.read_to_end(&mut request).await.unwrap();
            assert_eq!(request, b"request");
            accepted.write_all(b"response").await.unwrap();
            accepted.shutdown().await.unwrap();
        };
        tokio::join!(send, receive);

        let mut stream = client.open(Bytes::new()).await.unwrap();
        let (mut accepted, _) = server.accept().await.unwrap();
        stream.close_read();
        assert_eq!(
            stream.read_u8().await.unwrap_err().kind(),
            io::ErrorKind::BrokenPipe
        );
        stream.write_all(b"after close_read").await.unwrap();
        let mut data = [0; 16];
        accepted.read_exact(&mut data).await.unwrap();
        assert_eq!(&data, b"after close_read");
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn a_slow_stream_resets_after_four_mebibytes_while_others_continue() {
    timeout(Duration::from_secs(5), async {
        let (a, b) = duplex(MAX_DATA);
        let (client, server) = (Session::client(a), Session::server(b));
        let mut slow = client.open(Bytes::new()).await.unwrap();
        let (mut slow_receiver, _) = server.accept().await.unwrap();
        let payload = vec![1; MAX_DATA];
        for _ in 0..=RECEIVE_LIMIT / MAX_DATA {
            slow.write_all(&payload).await.unwrap();
        }
        let err = slow.read_u8().await.unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::ConnectionReset);
        assert_eq!(err.to_string(), QUEUE_FULL);

        let mut fast = client.open(Bytes::from_static(b"fast")).await.unwrap();
        let (mut accepted, target) = server.accept().await.unwrap();
        assert_eq!(target, "fast");
        fast.write_all(b"still responsive").await.unwrap();
        fast.shutdown().await.unwrap();
        let mut data = Vec::new();
        accepted.read_to_end(&mut data).await.unwrap();
        assert_eq!(data, b"still responsive");

        data.clear();
        let error = slow_receiver.read_to_end(&mut data).await.unwrap_err();
        assert_eq!(error.to_string(), QUEUE_FULL);
        assert_eq!(data.len(), RECEIVE_LIMIT);
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn mixed_frame_sizes_preserve_order_across_concurrent_streams() {
    timeout(Duration::from_secs(5), async {
        const SIZES: [usize; 8] = [
            1,
            700,
            COALESCE_MAX_PAYLOAD + 1,
            40,
            MAX_DATA + 5,
            3,
            COALESCE_MAX_PAYLOAD,
            9000,
        ];
        let payloads = |marker: u8| {
            SIZES
                .into_iter()
                .cycle()
                .take(20)
                .enumerate()
                .map(move |(index, size)| vec![marker + index as u8; size])
        };
        let (a, b) = duplex(4096);
        let (client, server) = (Session::client(a), Session::server(b));
        let mut tasks = JoinSet::new();
        for marker in [20, 50, 80, 110, 140, 170] {
            let mut stream = client
                .open(Bytes::copy_from_slice(&[marker]))
                .await
                .unwrap();
            let (mut accepted, id) = server.accept().await.unwrap();
            assert_eq!(&id[..], &[marker]);
            tasks.spawn(async move {
                for data in payloads(marker) {
                    stream.write_all(&data).await.unwrap();
                }
                stream.shutdown().await.unwrap();
            });
            tasks.spawn(async move {
                let mut data = Vec::new();
                accepted.read_to_end(&mut data).await.unwrap();
                assert_eq!(data, payloads(marker).flatten().collect::<Vec<_>>());
            });
        }
        while let Some(result) = tasks.join_next().await {
            result.unwrap();
        }
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn reset_reasons_and_invalid_frames_match_pinned_peer_rules() {
    timeout(Duration::from_secs(2), async {
        let (carrier, mut peer) = duplex(128);
        let server = Session::server(carrier);
        write_frame(&mut peer, OPEN, 0, b"").await;
        read_frame(&mut peer, RESET, 0, b"invalid stream id").await;
        read_frame(&mut peer, CLOSE, 0, b"").await;
        write_frame(&mut peer, OPEN, 1, b"address").await;
        let (mut first, address) = server.accept().await.unwrap();
        assert_eq!(address, "address");
        write_frame(&mut peer, OPEN, 1, b"duplicate").await;
        read_frame(&mut peer, RESET, 1, b"stream already exists").await;
        read_frame(&mut peer, CLOSE, 1, b"").await;
        write_frame(&mut peer, DATA, 1, b"\x7b").await;
        write_frame(&mut peer, RESET, 1, b"\t bad upstream \r\n").await;
        assert_eq!(first.read_u8().await.unwrap(), 0x7b);
        assert_eq!(
            first.read_u8().await.unwrap_err().to_string(),
            "bad upstream"
        );
        write_frame(&mut peer, PONG, 1, b"").await;
        server.closed().await;
        assert_eq!(
            server.handle.0.closed_error().to_string(),
            "invalid mux pong frame"
        );
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn simultaneous_large_writes_serialize_on_a_single_stream() {
    timeout(Duration::from_secs(5), async {
        const SIZE: usize = 2 * MAX_DATA + 17;
        let (a, b) = duplex(MAX_DATA / 2);
        let (client, server) = (Session::client(a), Session::server(b));
        let stream = Arc::new(AsyncMutex::new(client.open(Bytes::new()).await.unwrap()));
        let (mut accepted, _) = server.accept().await.unwrap();
        let read = tokio::spawn(async move {
            let mut data = Vec::new();
            accepted.read_to_end(&mut data).await.unwrap();
            assert_eq!(data.len(), 8 * SIZE);
            let mut seen = [false; 8];
            for block in data.as_chunks::<SIZE>().0 {
                let marker = usize::from(block[0]);
                assert!(!std::mem::replace(&mut seen[marker], true));
                assert!(block.iter().all(|&byte| usize::from(byte) == marker));
            }
        });
        let mut writers = JoinSet::new();
        for marker in 0..8 {
            let stream = stream.clone();
            writers.spawn(async move {
                stream
                    .lock()
                    .await
                    .write_all(&vec![marker; SIZE])
                    .await
                    .unwrap();
            });
        }
        while let Some(result) = writers.join_next().await {
            result.unwrap();
        }
        stream.lock().await.shutdown().await.unwrap();
        read.await.unwrap();
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn remote_reset_wakes_a_stream_waiting_for_send_space() {
    let (carrier, mut peer) = duplex(128);
    let session = Session::client(carrier);
    let (stream, ()) = tokio::join!(
        session.open(Bytes::new()),
        read_frame(&mut peer, OPEN, 1, b"")
    );
    let mut stream = stream.unwrap();
    let data = vec![1; WRITE_QUEUE_SIZE + MAX_DATA];
    let mut writing = std::pin::pin!(stream.write_all(&data));
    std::future::poll_fn(|cx| {
        assert!(writing.as_mut().poll(cx).is_pending());
        Poll::Ready(())
    })
    .await;

    // The peer reads no more frames. RESET still arrives on the carrier's reverse direction.
    write_frame(&mut peer, RESET, 1, b"upstream closed").await;
    let error = timeout(Duration::from_millis(200), writing)
        .await
        .unwrap()
        .unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::ConnectionReset);
    assert_eq!(error.to_string(), "upstream closed");
}
