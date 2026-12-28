use super::*;

fn output(flow: &mut Flow, now: Instant) -> Vec<Frame> {
    let mut frames = Vec::new();
    flow.output(now, 3, |metadata, payload, low_entropy| {
        frames.push(Frame {
            metadata,
            payload: payload.to_vec(),
            low_entropy,
        });
        Ok(())
    })
    .unwrap();
    frames
}

fn ack(before: u32, receive_window: u16) -> Frame {
    Frame {
        metadata: DatagramMetadata::Ack(AckMetadata {
            minute: 3,
            session_id: 7,
            sequence: 0,
            direction: DataDirection::ServerToClient,
            acknowledged_before: before,
            receive_window,
            prefix_padding: 0,
            suffix_padding: 0,
        }),
        payload: Vec::new(),
        low_entropy: false,
    }
}

fn data(sequence: u32) -> Frame {
    Frame {
        metadata: DatagramMetadata::Segment(TcpMetadata {
            minute: 3,
            session_id: 7,
            sequence,
            payload_len: 1,
            suffix_padding: 0,
            kind: SegmentKind::Data {
                direction: DataDirection::ClientToServer,
                acknowledged_before: 1,
                receive_window: 16,
                fragment: 0,
                prefix_padding: 0,
            },
        }),
        payload: vec![sequence as u8],
        low_entropy: false,
    }
}

#[test]
fn deferred_client_fragmentation_and_cumulative_ack_recovery() {
    let start = Instant::now();
    let profile = Arc::new(TrafficPattern {
        mode: 1,
        ..TrafficPattern::default()
    });
    let mut client = Flow::new(7, profile.clone(), Some(vec![12; 1313]), start);
    let mut server = Flow::new(7, profile, None, start);
    let first = output(&mut client, start);
    assert_eq!(first.len(), 1);
    assert!(first[0].opens() && first[0].payload.is_empty());
    let now = start + Duration::from_secs(2);
    assert!(output(&mut client, now - ACK_DELAY).is_empty());
    let mut retry = output(&mut client, now);
    assert_eq!(retry.len(), 1);
    server.input(retry.remove(0), now).unwrap();
    client
        .input(output(&mut server, now).remove(0), now)
        .unwrap();
    let mut data = output(&mut client, now);
    assert_eq!(data.len(), 3);
    assert_eq!(
        data.iter().map(|x| x.payload.len()).collect::<Vec<_>>(),
        [656, 656, 1]
    );
    assert!(data.iter().all(|x| x.low_entropy));
    for (index, f) in data.iter().enumerate() {
        assert!(matches!(f.metadata, DatagramMetadata::Segment(TcpMetadata {
            kind: SegmentKind::Data { fragment, .. }, ..
        }) if fragment == 2 - index as u8));
    }
    // Deliver only the last and middle fragments. The missing first one
    // should be retransmitted once upon the third explicit duplicate ACK.
    server.input(data.pop().unwrap(), now).unwrap();
    server.input(data.pop().unwrap(), now).unwrap();
    assert!(server.readable().is_empty());
    let now = now + ACK_DELAY;
    let mut replies = output(&mut server, now);
    assert_eq!(replies.len(), 1);
    assert!(matches!(
        replies[0].metadata,
        DatagramMetadata::Ack(AckMetadata {
            acknowledged_before: 1,
            receive_window: 4094,
            ..
        })
    ));
    client.input(replies.pop().unwrap(), now).unwrap();
    client.input(ack(1, 4094), now).unwrap();
    client.input(ack(1, 4094), now).unwrap();
    let mut retransmitted = output(&mut client, now);
    assert_eq!(
        retransmitted
            .iter()
            .filter(|x| !x.payload.is_empty())
            .count(),
        1
    );
    let first = retransmitted.remove(0);
    assert_eq!(first.sequence(), 1);
    server.input(first, now).unwrap();
    server.input(data.remove(0), now).unwrap();
    assert_eq!(server.next_recv, 4);
    for len in [656, 656, 1] {
        assert_eq!(server.readable().len(), len);
        server.advance(len, now);
    }
    assert!(server.readable().is_empty());
    client.input(ack(4, 0), now).unwrap();
    assert!(client.drained());
    client.queue_data(b"resume");
    assert!(output(&mut client, now).is_empty());
    client.input(ack(4, 16), now).unwrap();
    assert_eq!(output(&mut client, now)[0].payload, b"resume");
}

#[test]
fn receiver_binds_sequence_gaps_to_the_advertised_window_and_reopens_it_on_read() {
    let now = Instant::now();
    let mut client = Flow::new(7, Arc::default(), Some(Vec::new()), now);
    let mut server = Flow::new(7, Arc::default(), None, now);
    server
        .input(output(&mut client, now).remove(0), now)
        .unwrap();
    output(&mut server, now);
    for seq in (1..=MAX_WINDOW as u32 + 1).rev() {
        server.input(data(seq), now).unwrap();
    }
    assert_eq!(server.next_recv, 4097);
    let now = now + ACK_DELAY;
    let frames = output(&mut server, now);
    assert!(matches!(
        frames[0].metadata,
        DatagramMetadata::Ack(AckMetadata {
            receive_window: 0,
            acknowledged_before: 4097,
            ..
        })
    ));
    server.advance(1, now);
    let frames = output(&mut server, now + ACK_DELAY);
    assert!(matches!(
        frames[0].metadata,
        DatagramMetadata::Ack(AckMetadata {
            receive_window: 1,
            acknowledged_before: 4097,
            ..
        })
    ));
    let frames = output(&mut server, now + Duration::from_secs(7));
    assert_eq!(frames.len(), 1);
    assert!(matches!(frames[0].metadata, DatagramMetadata::Ack(_)));
    assert_eq!(
        server
            .output(now + IDLE, 3, |_, _, _| Ok(()))
            .unwrap_err()
            .kind(),
        io::ErrorKind::TimedOut
    );
}

#[test]
fn client_packet_session_opens_when_server_data_arrives_before_open_response() {
    let start = Instant::now();
    let profile = Arc::new(TrafficPattern {
        mode: 1,
        ..TrafficPattern::default()
    });
    let mut client = Flow::new(9, profile.clone(), Some(vec![7; 32]), start);
    let mut server = Flow::new(9, profile, None, start);

    // Client sends OpenRequest; deferred data waits while opening.
    let mut open_frames = output(&mut client, start);
    assert_eq!(open_frames.len(), 1);
    assert!(open_frames[0].opens());
    assert!(output(&mut client, start).is_empty());

    // Server receives OpenRequest and emits OpenResponse (seq 0) + Data (seq 1).
    server.input(open_frames.remove(0), start).unwrap();
    server.queue_data(b"ok");
    let mut server_frames = output(&mut server, start);
    assert_eq!(server_frames.len(), 2);
    let open_response = server_frames.remove(0);
    let server_data = server_frames.remove(0);

    // Deliver server Data (seq 1) before OpenResponse (seq 0).
    client.input(server_data, start).unwrap();
    assert!(!client.opening());

    // Deferred client data is now released immediately instead of stalling.
    let client_data = output(&mut client, start);
    assert_eq!(client_data.len(), 1);
    assert_eq!(client_data[0].payload, vec![7; 32]);

    // When the delayed OpenResponse arrives, buffered server data becomes readable.
    client.input(open_response, start).unwrap();
    assert_eq!(client.readable(), b"ok");
}

#[test]
fn packet_data_and_cumulative_acks_cross_sequence_zero_after_open() {
    let mut now = Instant::now();
    let mut client = Flow::new(7, Arc::default(), Some(Vec::new()), now);
    let mut server = Flow::new(7, Arc::default(), None, now);
    assert!(server.input(data(0), now).is_err());

    let open = output(&mut client, now).remove(0);
    let duplicate = Frame {
        metadata: open.metadata,
        payload: Vec::new(),
        low_entropy: false,
    };
    server.input(open, now).unwrap();
    client
        .input(output(&mut server, now).remove(0), now)
        .unwrap();
    now += ACK_DELAY;
    client
        .input(output(&mut server, now).remove(0), now)
        .unwrap();
    server
        .input(output(&mut client, now).remove(0), now)
        .unwrap();
    assert!(client.drained() && server.drained());

    // Skip the already delivered and acknowledged middle of the sequence space.
    client.next_send = u32::MAX;
    server.next_recv = u32::MAX;
    server.next_read = u32::MAX;
    for (sequence, payload) in [(u32::MAX, b"last".as_slice()), (0, b"zero"), (1, b"one")] {
        client.queue_data(payload);
        let frame = output(&mut client, now).remove(0);
        assert_eq!(frame.sequence(), sequence);
        server.input(frame, now).unwrap();
        assert_eq!(server.readable(), payload);
        server.advance(payload.len(), now);
        now += ACK_DELAY;
        let ack = output(&mut server, now).remove(0);
        assert!(matches!(
            ack.metadata,
            DatagramMetadata::Ack(AckMetadata { acknowledged_before, .. })
                if acknowledged_before == sequence.wrapping_add(1)
        ));
        client.input(ack, now).unwrap();
        assert!(client.drained());
    }

    // A late duplicate OPEN is not a second sequence-zero payload.
    server.next_recv = 0;
    server.next_read = 0;
    server.input(duplicate, now).unwrap();
    assert_eq!(server.next_recv, 0);
    assert!(server.readable().is_empty());
}

#[test]
fn sequence_aware_remote_close_waits_for_missing_segments_and_replies_to_unknown_close() {
    let start = Instant::now();
    let mut client = Flow::new(7, Arc::default(), Some(Vec::new()), start);
    let mut server = Flow::new(7, Arc::default(), None, start);
    server
        .input(output(&mut client, start).remove(0), start)
        .unwrap();
    let _ = output(&mut server, start);

    // CloseRequest arrives at seq 2 before Data seq 1.
    let close_req = Frame {
        metadata: control(7, 2, 3, SessionControl::CloseRequest, 0),
        payload: Vec::new(),
        low_entropy: false,
    };
    assert!(matches!(
        close_req.unknown_reply(3),
        Some(DatagramMetadata::Segment(TcpMetadata {
            sequence: 0,
            kind: SegmentKind::Session {
                control: SessionControl::CloseResponse,
                status: 0,
            },
            ..
        }))
    ));
    server.input(close_req, start).unwrap();
    assert_eq!(server.closed, None);

    // Delayed segment seq 1 arrives and satisfies the remote close sequence.
    server
        .input(data(1), start + Duration::from_millis(20))
        .unwrap();
    assert_eq!(server.closed, Some(SessionControl::CloseRequest));
    assert_eq!(server.readable(), [1]);

    // Nonzero status closes immediately without waiting for missing segments.
    let mut quota_server = Flow::new(7, Arc::default(), None, start);
    quota_server
        .input(
            Frame {
                metadata: control(7, 0, 3, SessionControl::OpenRequest, 0),
                payload: Vec::new(),
                low_entropy: false,
            },
            start,
        )
        .unwrap();
    let quota_close = Frame {
        metadata: DatagramMetadata::Segment(TcpMetadata {
            minute: 3,
            session_id: 7,
            sequence: 3,
            payload_len: 0,
            suffix_padding: 0,
            kind: SegmentKind::Session {
                control: SessionControl::CloseRequest,
                status: 1,
            },
        }),
        payload: Vec::new(),
        low_entropy: false,
    };
    quota_server.input(quota_close, start).unwrap();
    assert_eq!(quota_server.closed, Some(SessionControl::CloseRequest));
}
