use std::io;
use std::num::NonZeroUsize;
use std::time::Duration;

use mahoro_kcptun::carrier::PacketSession;
use mahoro_kcptun::fec::{Packet, Shard};
use mahoro_kcptun::packet::PlaintextEnvelope;
use mahoro_kcptun::udp::{KcpListener, KcpStream, UdpStreamOptions};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::UdpSocket;
use tokio::time::{sleep, timeout};

const TEST_TIMEOUT: Duration = Duration::from_secs(5);
const CONVERSATION: u32 = 0xf172_a93c;

fn udp_listener(
    socket: UdpSocket,
    fec: Option<(usize, usize)>,
    options: UdpStreamOptions,
) -> KcpListener {
    KcpListener::start(
        socket,
        PlaintextEnvelope::Null.into(),
        NonZeroUsize::new(1).unwrap(),
        options,
        move |id, envelope| PacketSession::new(id, 128, 32, 32, envelope, fec),
    )
    .unwrap()
}

fn peer_session(id: u32, fec: Option<(usize, usize)>) -> PacketSession {
    PacketSession::new(id, 128, 32, 32, PlaintextEnvelope::Null, fec).unwrap()
}

async fn connect(listener: &KcpListener) -> UdpSocket {
    let peer = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    peer.connect(listener.local_addr()).await.unwrap();
    peer
}

async fn submit(socket: &UdpSocket, session: &mut PacketSession, now: u64, data: &[u8]) {
    assert_eq!(session.write(data), data.len());
    for packet in session.flush(now).unwrap() {
        socket.send(&packet).await.unwrap();
    }
}

#[tokio::test]
async fn a_restarted_conversation_replaces_the_old_carrier_on_the_same_address() {
    timeout(TEST_TIMEOUT, async {
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let local = socket.local_addr().unwrap();
        let mut listener = udp_listener(socket, None, UdpStreamOptions::default());
        let peer = connect(&listener).await;
        let mut original = peer_session(CONVERSATION, None);
        submit(&peer, &mut original, 0, b"before").await;
        let (mut old, address) = listener.accept().await.unwrap();
        assert_eq!(address, peer.local_addr().unwrap());
        let mut before = [0; 6];
        old.read_exact(&mut before).await.unwrap();
        assert_eq!(&before, b"before");

        let mut replacement = peer_session(CONVERSATION + 1, None);
        let expected = [42; 115];
        assert_eq!(replacement.write(&expected), expected.len());
        let restart = replacement.flush(0).unwrap();
        assert_eq!(restart.len(), 2);
        // The second packet can arrive first, but carries a nonzero KCP sequence.
        peer.send(&restart[1]).await.unwrap();
        submit(&peer, &mut original, 1, b"still old").await;
        let mut old_payload = [0; 9];
        old.read_exact(&mut old_payload).await.unwrap();
        assert_eq!(&old_payload, b"still old");

        peer.send(&restart[0]).await.unwrap();
        peer.send(&restart[1]).await.unwrap();
        let (mut new, new_address) = listener.accept().await.unwrap();
        assert_eq!(new_address, address);
        let mut new_payload = [0; 115];
        new.read_exact(&mut new_payload).await.unwrap();
        assert_eq!(new_payload, expected);
        assert_eq!(
            old.read_u8().await.unwrap_err().kind(),
            io::ErrorKind::ConnectionAborted
        );

        listener.close().await.unwrap();
        assert_eq!(
            new.read_u8().await.unwrap_err().kind(),
            io::ErrorKind::ConnectionAborted
        );
        UdpSocket::bind(local).await.unwrap();
    })
    .await
    .expect("KCP listener conversation replacement stalled");
}

#[tokio::test]
async fn parity_waits_for_data_to_establish_a_route() {
    timeout(TEST_TIMEOUT, async {
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let mut listener = udp_listener(socket, Some((3, 2)), UdpStreamOptions::default());
        let peer = connect(&listener).await;
        let mut session = peer_session(CONVERSATION, Some((3, 2)));
        let payload: Vec<_> = (0..271)
            .map(|index| (index * 73 + index / 16) as u8)
            .collect();
        assert_eq!(session.write(&payload), payload.len());
        let packets = session.flush(0).unwrap();
        assert_eq!(packets.len(), 5);
        assert!(matches!(
            Packet::decode(&packets[3]).unwrap().shard,
            Shard::Parity(_)
        ));
        peer.send(&packets[3]).await.unwrap();
        assert!(
            timeout(Duration::from_millis(30), listener.accept())
                .await
                .is_err()
        );
        for index in [0, 1, 2, 4] {
            peer.send(&packets[index]).await.unwrap();
        }
        let (mut stream, _) = listener.accept().await.unwrap();
        let mut received = vec![0; payload.len()];
        stream.read_exact(&mut received).await.unwrap();
        assert_eq!(received, payload);
        listener.close().await.unwrap();
    })
    .await
    .expect("KCP listener did not accept the first FEC data shard");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn dropping_the_listener_releases_its_socket_with_an_accepted_stream_held() {
    timeout(TEST_TIMEOUT, async {
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let mut listener = udp_listener(socket, None, UdpStreamOptions::default());
        let local = listener.local_addr();
        let peer = connect(&listener).await;
        let mut session = peer_session(CONVERSATION, None);
        submit(&peer, &mut session, 0, b"x").await;
        let (mut stream, _) = listener.accept().await.unwrap();
        assert_eq!(stream.read_u8().await.unwrap(), b'x');
        drop(listener);
        assert_eq!(
            stream.read_u8().await.unwrap_err().kind(),
            io::ErrorKind::ConnectionAborted
        );
        loop {
            match UdpSocket::bind(local).await {
                Ok(_) => break,
                Err(error) if error.kind() == io::ErrorKind::AddrInUse => {
                    sleep(Duration::from_millis(1)).await;
                }
                Err(error) => panic!("rebind local socket: {error}"),
            }
        }
    })
    .await
    .expect("dropping the KCP listener left its socket bound");
}

#[tokio::test]
async fn an_idle_carrier_releases_capacity_while_the_application_still_holds_it() {
    timeout(TEST_TIMEOUT, async {
        let options = UdpStreamOptions {
            receive_idle_timeout: Some(Duration::from_millis(100)),
            ..UdpStreamOptions::default()
        };
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let mut listener = udp_listener(socket, None, options);
        let initial_peer = connect(&listener).await;
        let mut initial = peer_session(CONVERSATION, None);
        submit(&initial_peer, &mut initial, 0, b"a").await;
        let (mut idle, _) = listener.accept().await.unwrap();
        assert_eq!(idle.read_u8().await.unwrap(), b'a');
        assert_eq!(
            idle.read_u8().await.unwrap_err().kind(),
            io::ErrorKind::TimedOut
        );

        let second_peer = connect(&listener).await;
        let second_addr = second_peer.local_addr().unwrap();
        let mut second = KcpStream::start(
            second_peer,
            peer_session(CONVERSATION, None),
            UdpStreamOptions::default(),
        )
        .unwrap();
        second.write_all(b"b").await.unwrap();
        let (mut live, accepted_addr) = listener.accept().await.unwrap();
        assert_eq!(accepted_addr, second_addr);
        assert_eq!(live.read_u8().await.unwrap(), b'b');
        listener.close().await.unwrap();
    })
    .await
    .expect("an idle KCP stream kept the listener at capacity");
}
