use super::*;

use tokio::io::duplex;
use tokio::sync::Mutex as AsyncMutex;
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

#[tokio::test]
async fn canceled_writes_on_reset_streams_release_space_for_live_writers() {
    timeout(Duration::from_secs(2), async {
        let (carrier, mut peer) = duplex(3 * HEADER_LEN);
        let session = Session::client(carrier);
        let mut first = session.open(Bytes::new()).await.unwrap();
        let mut second = session.open(Bytes::new()).await.unwrap();
        let mut live = session.open(Bytes::new()).await.unwrap();

        // Keep both streams but cancel their blocked writes. Two stale reservations
        // would leave less than a DATA frame even when the carrier drains.
        let data = vec![1; MAX_DATA * 3];
        for stream in [&mut first, &mut second] {
            let mut writing = std::pin::pin!(stream.write_all(&data));
            std::future::poll_fn(|cx| {
                assert!(writing.as_mut().poll(cx).is_pending());
                Poll::Ready(())
            })
            .await;
        }
        for (id, stream) in [(1, &mut first), (2, &mut second)] {
            write_frame(&mut peer, RESET, id, b"reset").await;
            assert_eq!(
                stream.read_u8().await.unwrap_err().kind(),
                io::ErrorKind::ConnectionReset
            );
        }
        for id in 1..=3 {
            read_frame(&mut peer, OPEN, id, b"").await;
        }
        let block = &data[..MAX_DATA];
        for _ in 0..2 {
            read_frame(&mut peer, DATA, 1, block).await;
        }
        live.write_all(block).await.unwrap();
        read_frame(&mut peer, DATA, 3, block).await;
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn full_accept_queue_resets_only_excess_opens_and_close_releases_the_rest() {
    timeout(Duration::from_secs(2), async {
        let (carrier, mut peer) = duplex(128);
        let server = Session::server(carrier);
        write_frame(&mut peer, OPEN, 1, b"live").await;
        let (mut live, _) = server.accept().await.unwrap();
        let excess = ACCEPT_BACKLOG as u32 + 2;
        for id in 2..excess {
            write_frame(&mut peer, OPEN, id, &id.to_be_bytes()).await;
        }
        write_frame(&mut peer, OPEN, excess, b"").await;
        read_frame(&mut peer, RESET, excess, QUEUE_FULL.as_bytes()).await;
        read_frame(&mut peer, CLOSE, excess, b"").await;
        write_frame(&mut peer, DATA, 1, b"a").await;
        assert_eq!(live.read_u8().await.unwrap(), b'a');

        let (accepted, payload) = server.accept().await.unwrap();
        assert_eq!(&payload[..], &2u32.to_be_bytes());
        let pending = Arc::downgrade(&server.handle.0.peer(3).unwrap());
        server.close();
        assert!(pending.upgrade().is_none());
        assert_eq!(
            server.accept().await.err().unwrap().kind(),
            io::ErrorKind::BrokenPipe
        );
        drop(accepted);
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn unaccepted_streams_share_a_byte_window_until_delivery() {
    timeout(Duration::from_secs(3), async {
        let (carrier, mut peer) = duplex(MAX_DATA);
        let server = Session::server(carrier);
        let payload = vec![4; MAX_FRAME];
        write_frame(&mut peer, OPEN, 1, &payload).await;
        for _ in 0..RECEIVE_LIMIT / MAX_FRAME {
            write_frame(&mut peer, DATA, 1, &payload).await;
        }
        write_frame(&mut peer, OPEN, 2, b"x").await;
        read_frame(&mut peer, RESET, 2, QUEUE_FULL.as_bytes()).await;
        read_frame(&mut peer, CLOSE, 2, b"").await;

        let (mut first, address) = server.accept().await.unwrap();
        assert_eq!(&address[..], payload);
        write_frame(&mut peer, OPEN, 3, b"next").await;
        let (_, next) = server.accept().await.unwrap();
        assert_eq!(next, "next");
        write_frame(&mut peer, CLOSE, 1, b"").await;
        let mut received = Vec::new();
        first.read_to_end(&mut received).await.unwrap();
        assert_eq!(received.len(), RECEIVE_LIMIT);
        assert!(received.iter().all(|&byte| byte == 4));
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn canceling_a_notified_accept_transfers_the_stream_and_close_wakes_waiters() {
    timeout(Duration::from_secs(2), async {
        let (carrier, mut peer) = duplex(128);
        let server = Session::server(carrier);
        let mut canceled = Box::pin(server.accept());
        let mut next = Box::pin(server.accept());
        let mut last = Box::pin(server.accept());
        std::future::poll_fn(|cx| {
            for accept in [&mut canceled, &mut next, &mut last] {
                assert!(accept.as_mut().poll(cx).is_pending());
            }
            Poll::Ready(())
        })
        .await;
        write_frame(&mut peer, OPEN, 1, b"target").await;
        write_frame(&mut peer, PING, 0, b"").await;
        read_frame(&mut peer, PONG, 0, b"").await;
        drop(canceled);
        let (mut stream, payload) = next.await.unwrap();
        assert_eq!(payload, "target");
        write_frame(&mut peer, PONG, 1, b"").await;
        assert_eq!(
            last.await.err().unwrap().to_string(),
            "invalid mux pong frame"
        );
        assert_eq!(
            stream.read_u8().await.unwrap_err().to_string(),
            "invalid mux pong frame"
        );
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn dropping_the_acceptor_releases_pending_streams_but_keeps_live_streams_running() {
    timeout(Duration::from_secs(2), async {
        let (carrier, mut peer) = duplex(128);
        let server = Session::server(carrier);
        write_frame(&mut peer, OPEN, 1, b"").await;
        let (mut live, _) = server.accept().await.unwrap();
        write_frame(&mut peer, OPEN, 2, b"").await;
        write_frame(&mut peer, DATA, 2, b"queued").await;
        write_frame(&mut peer, DATA, 1, b"a").await;
        assert_eq!(live.read_u8().await.unwrap(), b'a');
        drop(server);
        read_frame(&mut peer, CLOSE, 2, b"").await;
        live.write_all(b"reply").await.unwrap();
        live.shutdown().await.unwrap();
        read_frame(&mut peer, DATA, 1, b"reply").await;
        read_frame(&mut peer, CLOSE, 1, b"").await;
        drop(live);
        assert!(Frame::read(&mut peer).await.unwrap().is_none());
    })
    .await
    .unwrap();
}

#[tokio::test(start_paused = true)]
async fn stalled_writer_backpressures_repeated_open_drop_and_preserves_every_close() {
    timeout(Duration::from_secs(3), async {
        let (carrier, mut peer) = duplex(HEADER_LEN);
        let server = Session::server(carrier);
        // One CLOSE fits in the carrier, one is in write_all, the rest are queued.
        let next = CONTROL_BACKLOG as u32 + 3;
        for id in 1..next {
            write_frame(&mut peer, OPEN, id, b"").await;
            drop(server.accept().await.unwrap());
        }
        write_frame(&mut peer, OPEN, next, b"").await;
        assert!(
            timeout(Duration::from_secs(1), server.accept())
                .await
                .is_err()
        );
        read_frame(&mut peer, CLOSE, 1, b"").await;
        drop(server.accept().await.unwrap());
        for id in 2..=next {
            read_frame(&mut peer, CLOSE, id, b"").await;
        }
    })
    .await
    .unwrap();
}

#[tokio::test(start_paused = true)]
async fn stalled_writer_bounds_protocol_replies_without_losing_resets() {
    timeout(Duration::from_secs(3), async {
        let (carrier, peer) = duplex(HEADER_LEN);
        let _client = Session::client(carrier);
        let (mut reader, mut writer) = tokio::io::split(peer);
        let count = CONTROL_BACKLOG as u32 + 5;
        let mut wire = Vec::new();
        for id in 1..=count {
            append_header(&mut wire, OPEN, id, 0);
        }
        let mut sending = std::pin::pin!(writer.write_all(&wire));
        assert!(timeout(Duration::from_secs(1), &mut sending).await.is_err());
        let drain = async {
            for id in 1..=count {
                read_frame(&mut reader, RESET, id, b"unexpected open").await;
                read_frame(&mut reader, CLOSE, id, b"").await;
            }
        };
        let (sent, ()) = tokio::join!(sending, drain);
        sent.unwrap();
    })
    .await
    .unwrap();
}

#[tokio::test(start_paused = true)]
async fn stalled_writer_does_not_replay_a_timer_backlog() {
    let (carrier, mut peer) = duplex(HEADER_LEN);
    let _session = Session::client(carrier);
    tokio::task::yield_now().await;
    for _ in 0..12 {
        advance(KEEPALIVE).await;
        tokio::task::yield_now().await;
    }
    write_frame(&mut peer, PING, 0, b"").await;
    // At most one keepalive each in the carrier, writer and queue.
    timeout(Duration::from_secs(1), async {
        for _ in 0..=3 {
            let frame = Frame::read(&mut peer).await.unwrap().unwrap();
            assert_eq!(frame.id, 0);
            assert!(frame.payload.is_empty());
            if frame.command == PONG {
                return;
            }
            assert_eq!(frame.command, DATA);
        }
        panic!("queued stale keepalives ahead of PONG");
    })
    .await
    .unwrap();
}
