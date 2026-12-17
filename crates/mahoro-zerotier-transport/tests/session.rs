// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

use std::io;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use mahoro_zerotier_transport::tcpfallback::{
    Record, Session, encode_packet, hello_record, read_record,
};
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream, duplex};
use tokio::sync::{Notify, mpsc};
use tokio::time::Instant;

fn remote() -> SocketAddr {
    "10.0.0.1:9993".parse().unwrap()
}

async fn opened() -> (Arc<Session>, DuplexStream) {
    let (stream, mut peer) = duplex(16);
    let session = Session::new(Box::new(stream)).await.unwrap();
    assert_eq!(read_record(&mut peer).await.unwrap(), Record::Hello);
    (Arc::new(session), peer)
}

fn serving(session: &Arc<Session>) -> tokio::task::JoinHandle<io::Result<()>> {
    let session = session.clone();
    tokio::spawn(async move { session.run(|_, _| async { Ok(()) }).await })
}

#[tokio::test]
async fn queue_sizes_and_session_transitions_match_go() {
    for line in include_str!("session.jsonl").lines() {
        let expected: Value = serde_json::from_str(line).unwrap();
        let (session, mut peer) = opened().await;
        if expected[0] == "queue" {
            let size = expected[1].as_u64().unwrap() as usize;
            let packet = vec![0; size];
            let mut accepted = 0;
            let reason = loop {
                if let Err(e) = session.send(remote(), &packet) {
                    break e.to_string();
                }
                accepted += 1;
                assert!(accepted <= 65536);
            };
            session.close().unwrap();
            let closed = session.send(remote(), &packet).unwrap_err().to_string();
            assert_eq!(expected, json!(["queue", size, accepted, reason, closed]));
            continue;
        }
        let (send, mut receive) = mpsc::channel(1);
        let running = session.clone();
        let resume = Arc::new(Notify::new());
        let release = resume.clone();
        let task = tokio::spawn(async move {
            running
                .run(move |addr, data| {
                    let message = format!("{addr} {}", std::str::from_utf8(&data).unwrap());
                    send.try_send(message).unwrap();
                    let release = release.clone();
                    async move {
                        release.notified().await;
                        Err(io::Error::other("consumer stopped"))
                    }
                })
                .await
        });
        session.send(remote(), b"outbound").unwrap();
        let Record::Packet {
            remote: Some(destination),
            packet,
        } = read_record(&mut peer).await.unwrap()
        else {
            panic!("no outbound packet")
        };
        peer.write_all(&hello_record()).await.unwrap();
        peer.write_all(&[0x17, 3, 3, 0, 2, 0, 0xaa]).await.unwrap();
        peer.write_all(&encode_packet(remote(), b"payload").unwrap())
            .await
            .unwrap();
        let received = receive.recv().await.unwrap();
        let duplicate = session.run(|_, _| async { Ok(()) }).await.unwrap_err();
        resume.notify_one();
        let first = task.await.unwrap().unwrap_err();
        let again = session.close().unwrap_err();
        let after = session.run(|_, _| async { Ok(()) }).await.unwrap_err();
        assert_eq!(
            expected,
            json!([
                "run",
                destination.to_string(),
                std::str::from_utf8(&packet).unwrap(),
                received,
                duplicate.to_string(),
                first.to_string(),
                again.to_string(),
                after.to_string()
            ])
        );
        assert_eq!(peer.read(&mut [0]).await.unwrap(), 0);
    }
}

#[tokio::test(start_paused = true)]
async fn hello_and_record_writes_expire_after_ten_seconds() {
    let (stream, _unread) = duplex(1);
    let started = Instant::now();
    let Err(error) = Session::new(Box::new(stream)).await else {
        panic!("blocked hello succeeded")
    };
    assert_eq!(error.kind(), io::ErrorKind::TimedOut);
    assert_eq!(started.elapsed(), Duration::from_secs(10));

    let (session, _peer) = opened().await;
    session.send(remote(), &[0; 65524]).unwrap();
    let started = Instant::now();
    let task = serving(&session);
    tokio::task::yield_now().await;
    // The record now being written still consumes the entire queue budget.
    assert_eq!(
        session.send(remote(), &[]).unwrap_err().kind(),
        io::ErrorKind::WouldBlock
    );
    assert_eq!(
        task.await.unwrap().unwrap_err().kind(),
        io::ErrorKind::TimedOut
    );
    assert_eq!(started.elapsed(), Duration::from_secs(10));
}

#[tokio::test(start_paused = true)]
async fn full_ignored_records_reset_the_idle_deadline() {
    let (session, mut peer) = opened().await;
    let start = Instant::now();
    let task = serving(&session);
    tokio::time::sleep(Duration::from_secs(59)).await;
    peer.write_all(&hello_record()).await.unwrap();
    tokio::time::sleep(Duration::from_secs(59)).await;
    // A partial record does not extend the deadline.
    peer.write_all(&[0x17, 3]).await.unwrap();
    assert_eq!(
        task.await.unwrap().unwrap_err().kind(),
        io::ErrorKind::TimedOut
    );
    assert_eq!(start.elapsed(), Duration::from_secs(119));
}

#[tokio::test]
async fn close_is_idempotent_and_aborts_blocked_io() {
    for before in [false, true] {
        let (session, mut peer) = opened().await;
        let task = if before {
            None
        } else {
            Some(serving(&session))
        };
        tokio::task::yield_now().await;
        session.close().unwrap();
        session.close().unwrap();
        if let Some(task) = task {
            task.await.unwrap().unwrap();
        } else {
            assert_eq!(
                serving(&session).await.unwrap().unwrap_err().kind(),
                io::ErrorKind::NotConnected
            );
        }
        assert_eq!(peer.read(&mut [0]).await.unwrap(), 0);
    }
    let (session, mut peer) = opened().await;
    let task = serving(&session);
    tokio::task::yield_now().await;
    task.abort();
    assert!(task.await.unwrap_err().is_cancelled());
    assert_eq!(
        session.send(remote(), &[1]).unwrap_err().kind(),
        io::ErrorKind::NotConnected
    );
    assert_eq!(peer.read(&mut [0]).await.unwrap(), 0);
}
