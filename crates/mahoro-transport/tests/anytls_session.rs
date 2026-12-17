use std::io::{self, BufRead, BufReader};
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::time::Duration;

use mahoro_common::buffer_pool::UDP_RECEIVE_BUFFER_SIZE;
use mahoro_transport::anytls::{
    ClientPadding, ClientSession, DEFAULT_PADDING_SCHEME, PaddingScheme, Stream,
    read_authentication, serve,
};
use mahoro_transport::socks5::SocksAddr;
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, duplex, split};
use tokio::net::{TcpListener, TcpStream};
use tokio::time::{sleep, timeout};

const PASSWORD: &[u8] = b"mahoro-anytls-fixture";
const CUSTOM: &[u8] = b"stop=5\n0=9-9\n1=181-181,c,241-241\n2=55-55,c,110-110";
const WAIT: Duration = Duration::from_secs(15);

fn scheme() -> ClientPadding {
    ClientPadding::new(PaddingScheme::parse(DEFAULT_PADDING_SCHEME).unwrap())
}

fn server_scheme() -> Arc<PaddingScheme> {
    Arc::new(PaddingScheme::parse(CUSTOM).unwrap())
}

fn check_user(digest: &[u8; 32]) -> Option<&'static str> {
    let expected = Sha256::digest(PASSWORD);
    bool::from(digest[..].ct_eq(expected.as_slice())).then_some("fixture-user")
}

async fn transfer(stream: &mut Stream, send: [u8; 2], expect: [u8; 2]) {
    let sent = send.repeat(64 * 1024);
    let mut received = vec![0; sent.len()];
    let (mut rx, mut tx) = split(stream);
    tokio::try_join!(
        async {
            tx.write_all(&sent).await?;
            tx.flush().await
        },
        async {
            rx.read_exact(&mut received).await?;
            Ok(())
        },
    )
    .unwrap();
    assert_eq!(received, expect.repeat(64 * 1024));
}

async fn echo_stream(user: &'static str, mut stream: Stream) {
    assert_eq!(user, "fixture-user");
    let destination = SocksAddr::read_async(&mut stream).await.unwrap();
    if destination == SocksAddr::Domain("refused.test".to_owned(), 443) {
        stream
            .report_open(Err(io::Error::other("fixture rejected destination")))
            .await
            .unwrap();
        return;
    }
    assert_eq!(destination, ipv6_destination());
    stream.report_open(Ok(())).await.unwrap();
    transfer(&mut stream, [0xa2, 0x8e], [0x42, 0x19]).await;
    stream.shutdown().await.unwrap();
}

fn ipv6_destination() -> SocksAddr {
    SocksAddr::Ipv6("2001:db8::1".parse().unwrap(), 443)
}

async fn exchange(client: &ClientSession, count: usize) {
    for index in 0..count {
        if index == 1 {
            let mut stream = client
                .open(&SocksAddr::Domain("refused.test".to_owned(), 443))
                .await
                .unwrap();
            let error = stream.read_u8().await.unwrap_err();
            assert_eq!(error.to_string(), "remote: fixture rejected destination");
        } else {
            let mut stream = client.open(&ipv6_destination()).await.unwrap();
            transfer(&mut stream, [0x42, 0x19], [0xa2, 0x8e]).await;
            assert_eq!(stream.read(&mut [0]).await.unwrap(), 0);
        }
    }
}

#[tokio::test]
async fn negotiated_padding_and_stream_lifecycle() {
    timeout(WAIT, async {
        let (client, server) = duplex(257);
        let server = tokio::spawn(serve(server, server_scheme(), check_user, echo_stream));
        let padding = scheme();
        let client = ClientSession::start(client, PASSWORD, padding.clone(), "mahoro-fixture")
            .await
            .unwrap();
        exchange(&client, 3).await;
        assert_eq!(padding.current().raw(), CUSTOM);
        let mut first = client.open(&ipv6_destination()).await.unwrap();
        let mut second = client.open(&ipv6_destination()).await.unwrap();
        tokio::join!(
            transfer(&mut first, [0x42, 0x19], [0xa2, 0x8e]),
            transfer(&mut second, [0x42, 0x19], [0xa2, 0x8e]),
        );
        assert_eq!(first.read(&mut [0]).await.unwrap(), 0);
        assert_eq!(second.read(&mut [0]).await.unwrap(), 0);
        assert!(!client.is_closed());
        client.close();
        server.await.unwrap().unwrap();
    })
    .await
    .unwrap();
}

async fn write_frame(io: &mut (impl AsyncWrite + Unpin), command: u8, id: u32, data: &[u8]) {
    io.write_u8(command).await.unwrap();
    io.write_u32(id).await.unwrap();
    io.write_u16(data.len() as u16).await.unwrap();
    io.write_all(data).await.unwrap();
}

async fn read_frame(io: &mut (impl AsyncRead + Unpin)) -> (u8, u32, Vec<u8>) {
    let command = io.read_u8().await.unwrap();
    let id = io.read_u32().await.unwrap();
    let mut data = vec![0; usize::from(io.read_u16().await.unwrap())];
    io.read_exact(&mut data).await.unwrap();
    (command, id, data)
}

#[tokio::test]
async fn authenticates_before_opening_and_answers_heartbeats() {
    timeout(WAIT, async {
        let (mut client, server) = duplex(256);
        let server = tokio::spawn(serve(server, server_scheme(), check_user, echo_stream));
        let padding = server_scheme();
        client
            .write_all(&padding.authentication(PASSWORD).unwrap())
            .await
            .unwrap();
        write_frame(&mut client, 1, 1, &[]).await;
        assert_eq!(
            read_frame(&mut client).await,
            (5, 0, b"client did not send its settings".to_vec())
        );
        assert_eq!(
            server.await.unwrap().unwrap_err().kind(),
            io::ErrorKind::InvalidData
        );

        let (mut client, server) = duplex(256);
        let server = tokio::spawn(serve(server, padding.clone(), check_user, echo_stream));
        client
            .write_all(&padding.authentication(PASSWORD).unwrap())
            .await
            .unwrap();
        let settings = format!("v=1\npadding-md5={}", padding.digest());
        write_frame(&mut client, 4, 0, settings.as_bytes()).await;
        write_frame(&mut client, 8, 42, &[]).await;
        assert_eq!(read_frame(&mut client).await, (9, 42, Vec::new()));
        client.shutdown().await.unwrap();
        server.await.unwrap().unwrap();

        let (mut client, server) = duplex(256);
        let server = tokio::spawn(serve(server, padding.clone(), check_user, echo_stream));
        client
            .write_all(&padding.authentication(b"wrong password").unwrap())
            .await
            .unwrap();
        assert_eq!(
            server.await.unwrap().unwrap_err().kind(),
            io::ErrorKind::PermissionDenied
        );
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn authentication_must_arrive_within_one_packet_buffer_read() {
    fn auth_prefix(padding_len: usize) -> Vec<u8> {
        let mut prefix = Vec::with_capacity(34 + padding_len);
        prefix.extend_from_slice(&Sha256::digest(PASSWORD));
        prefix.extend_from_slice(&(padding_len as u16).to_be_bytes());
        prefix.resize(34 + padding_len, 0);
        prefix
    }

    timeout(WAIT, async {
        let padding = server_scheme();
        let prelude = auth_prefix(5);
        let max_padding = UDP_RECEIVE_BUFFER_SIZE - 34;
        let oversized = auth_prefix(max_padding + 1);
        for incomplete in [
            &prelude[..31],
            &prelude[..33],
            &prelude[..prelude.len() - 1],
            oversized.as_slice(),
        ] {
            let (mut client, server) = duplex(UDP_RECEIVE_BUFFER_SIZE + 64);
            let server = tokio::spawn(serve(server, padding.clone(), check_user, echo_stream));
            client.write_all(incomplete).await.unwrap();
            assert_eq!(
                server.await.unwrap().unwrap_err().kind(),
                io::ErrorKind::UnexpectedEof
            );
        }

        // Exact maximum packet-buffer authentication succeeds and handles following frames.
        let (mut client, server) = duplex(UDP_RECEIVE_BUFFER_SIZE + 64);
        let server = tokio::spawn(serve(server, padding.clone(), check_user, echo_stream));
        client.write_all(&auth_prefix(max_padding)).await.unwrap();
        let settings = format!("v=1\npadding-md5={}", padding.digest());
        write_frame(&mut client, 4, 0, settings.as_bytes()).await;
        write_frame(&mut client, 8, 7, &[]).await;
        assert_eq!(read_frame(&mut client).await, (9, 7, Vec::new()));
        client.shutdown().await.unwrap();
        server.await.unwrap().unwrap();

        // Trailing session frames coalesced into the first read are preserved.
        let (mut client, server) = duplex(4096);
        let server = tokio::spawn(serve(server, padding.clone(), check_user, echo_stream));
        let mut combined = auth_prefix(5);
        let settings_bytes = settings.as_bytes();
        combined.push(4);
        combined.extend_from_slice(&0u32.to_be_bytes());
        combined.extend_from_slice(&(settings_bytes.len() as u16).to_be_bytes());
        combined.extend_from_slice(settings_bytes);
        combined.push(8);
        combined.extend_from_slice(&9u32.to_be_bytes());
        combined.extend_from_slice(&0u16.to_be_bytes());
        client.write_all(&combined).await.unwrap();
        assert_eq!(read_frame(&mut client).await, (9, 9, Vec::new()));
        client.shutdown().await.unwrap();
        server.await.unwrap().unwrap();
    })
    .await
    .unwrap();
}

#[tokio::test(start_paused = true)]
async fn carrier_waits_for_complete_data_reads_and_releases_on_stream_close() {
    timeout(WAIT, async {
        let (mut peer, server) = duplex(256);
        let (opened, mut accepted) = tokio::sync::mpsc::channel(1);
        let padding = server_scheme();
        let server = tokio::spawn(serve(
            server,
            padding.clone(),
            check_user,
            move |_, stream| {
                let opened = opened.clone();
                async move {
                    assert!(opened.send(stream).await.is_ok());
                }
            },
        ));
        peer.write_all(&padding.authentication(PASSWORD).unwrap())
            .await
            .unwrap();
        let settings = format!("v=1\npadding-md5={}", padding.digest());
        write_frame(&mut peer, 4, 0, settings.as_bytes()).await;
        write_frame(&mut peer, 1, 1, &[]).await;
        let mut stream = accepted.recv().await.unwrap();

        let deadline = Duration::from_millis(40);
        assert!(timeout(deadline, stream.read_u8()).await.is_err());
        write_frame(&mut peer, 2, 1, b"ab").await;
        write_frame(&mut peer, 8, 42, &[]).await;
        assert_eq!(stream.read_u8().await.unwrap(), b'a');
        assert!(timeout(deadline, peer.read_u8()).await.is_err());
        assert_eq!(stream.read_u8().await.unwrap(), b'b');
        assert_eq!(read_frame(&mut peer).await, (9, 42, Vec::new()));

        write_frame(&mut peer, 2, 1, b"cd").await;
        write_frame(&mut peer, 8, 43, &[]).await;
        assert_eq!(stream.read_u8().await.unwrap(), b'c');
        stream.shutdown().await.unwrap();
        let mut replies = [read_frame(&mut peer).await, read_frame(&mut peer).await];
        replies.sort_unstable();
        assert_eq!(replies, [(3, 1, Vec::new()), (9, 43, Vec::new())]);
        assert_eq!(stream.read(&mut [0]).await.unwrap(), 0);
        peer.shutdown().await.unwrap();
        server.await.unwrap().unwrap();
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn missing_ack_for_reused_stream_closes_session() {
    timeout(WAIT, async {
        let (client, mut peer) = duplex(256);
        let peer = tokio::spawn(async move {
            assert_eq!(
                read_authentication(&mut peer, check_user).await.unwrap(),
                "fixture-user"
            );
            assert_eq!(read_frame(&mut peer).await.0, 4);
            assert_eq!(read_frame(&mut peer).await, (1, 1, Vec::new()));
            assert_eq!(read_frame(&mut peer).await.0, 2);
            write_frame(&mut peer, 10, 0, b"v=2").await;
            write_frame(&mut peer, 7, 1, &[]).await;
            write_frame(&mut peer, 2, 1, b"ready").await;
            write_frame(&mut peer, 3, 1, &[]).await;
            assert_eq!(read_frame(&mut peer).await, (1, 2, Vec::new()));
            assert_eq!(read_frame(&mut peer).await.0, 2);
            assert_eq!(peer.read(&mut [0]).await.unwrap(), 0);
        });
        let no_padding = ClientPadding::new(PaddingScheme::parse(b"stop=0").unwrap());
        let client = ClientSession::start(client, PASSWORD, no_padding, "mahoro-fixture")
            .await
            .unwrap();
        let mut first = client.open(&ipv6_destination()).await.unwrap();
        let mut data = Vec::new();
        first.read_to_end(&mut data).await.unwrap();
        assert_eq!(data, b"ready");
        let mut stalled = client.open(&ipv6_destination()).await.unwrap();
        assert_eq!(
            timeout(Duration::from_secs(5), stalled.read(&mut [0]))
                .await
                .unwrap()
                .unwrap(),
            0
        );
        assert!(client.is_closed());
        peer.await.unwrap();
    })
    .await
    .unwrap();
}

async fn next_non_padding_record(peer: &mut (impl AsyncRead + Unpin)) -> (u8, u32, Vec<u8>) {
    loop {
        let frame = read_frame(peer).await;
        if frame.0 != 0 {
            return frame;
        }
    }
}

async fn expect_open(peer: &mut (impl AsyncRead + Unpin), id: u32) {
    assert_eq!(next_non_padding_record(peer).await, (1, id, Vec::new()));
    let (command, stream, address) = next_non_padding_record(peer).await;
    assert_eq!(
        (command, stream, address),
        (2, id, ipv6_destination().to_bytes().unwrap())
    );
}

async fn open_watch_peer(mut peer: impl AsyncRead + AsyncWrite + Unpin) {
    read_authentication(&mut peer, check_user).await.unwrap();
    assert_eq!(read_frame(&mut peer).await.0, 4);
    expect_open(&mut peer, 1).await;
    write_frame(&mut peer, 6, 0, b"stop=0").await;
    write_frame(&mut peer, 10, 0, b"v=2").await;
    write_frame(&mut peer, 2, 1, b"1").await;

    expect_open(&mut peer, 2).await;
    let interval = Duration::from_millis(1650);
    sleep(interval).await;
    write_frame(&mut peer, 2, 1, b"2").await;
    expect_open(&mut peer, 3).await;

    // The third SYN replaces the second's deadline. An ACK for any stream
    // cancels the new deadline while its payload is still in flight.
    sleep(interval).await;
    peer.write_all(&[7, 0, 0, 0, 99, 0, 1]).await.unwrap();
    sleep(interval).await;
    peer.write_all(b"x").await.unwrap();
    write_frame(&mut peer, 2, 3, b"3").await;
}

#[tokio::test]
async fn latest_open_deadline_is_cancelled_by_any_ack_header() {
    timeout(WAIT, async {
        let (client, peer) = duplex(256);
        let padding = ClientPadding::new(PaddingScheme::parse(b"stop=0").unwrap());
        let client = ClientSession::start(client, PASSWORD, padding, "mahoro-fixture")
            .await
            .unwrap();
        let exchange = async {
            let mut first = client.open(&ipv6_destination()).await.unwrap();
            assert_eq!(first.read_u8().await.unwrap(), b'1');
            let _second = client.open(&ipv6_destination()).await.unwrap();
            assert_eq!(first.read_u8().await.unwrap(), b'2');
            let mut third = client.open(&ipv6_destination()).await.unwrap();
            assert_eq!(third.read_u8().await.unwrap(), b'3');
        };
        tokio::join!(open_watch_peer(peer), exchange);
    })
    .await
    .unwrap();
}

struct Probe(Child);

impl Probe {
    async fn wait(mut self) {
        let status = tokio::task::spawn_blocking(move || self.0.wait())
            .await
            .unwrap()
            .unwrap();
        assert!(status.success(), "Go AnyTLS fixture failed: {status}");
    }
}

impl Drop for Probe {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

#[tokio::test]
#[ignore = "requires the pinned Go AnyTLS probe built by anytls-session-parity.py"]
async fn pinned_mihomo_interop() {
    timeout(WAIT, async {
        let fixture = std::env::var_os("MAHORO_ANYTLS_SESSION_PROBE").unwrap();
        let mut go = Probe(
            Command::new(&fixture)
                .arg("serve")
                .stdout(Stdio::piped())
                .spawn()
                .unwrap(),
        );
        let mut address = String::new();
        BufReader::new(go.0.stdout.take().unwrap())
            .read_line(&mut address)
            .unwrap();
        let padding = scheme();
        for count in [3, 1] {
            let socket = TcpStream::connect(address.trim()).await.unwrap();
            let client = ClientSession::start(socket, PASSWORD, padding.clone(), "mahoro-fixture")
                .await
                .unwrap();
            exchange(&client, count).await;
            assert_eq!(padding.current().raw(), CUSTOM);
            client.close();
        }
        go.wait().await;

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let go = Probe(
            Command::new(&fixture)
                .arg("client")
                .arg(listener.local_addr().unwrap().to_string())
                .spawn()
                .unwrap(),
        );
        for _ in 0..2 {
            let (socket, _) = listener.accept().await.unwrap();
            serve(socket, server_scheme(), check_user, echo_stream)
                .await
                .unwrap();
        }
        go.wait().await;

        let go = Probe(
            Command::new(&fixture)
                .arg("open-watch")
                .arg(listener.local_addr().unwrap().to_string())
                .spawn()
                .unwrap(),
        );
        let (socket, _) = listener.accept().await.unwrap();
        open_watch_peer(socket).await;
        go.wait().await;
    })
    .await
    .unwrap();
}
