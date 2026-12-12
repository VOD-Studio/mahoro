use std::env;
use std::io;
use std::net::SocketAddr;
use std::process::Stdio;
use std::time::{Duration, Instant};

use kcptun_rs::carrier::PacketSession;
use kcptun_rs::fec::{Packet, Shard};
use kcptun_rs::packet::PlaintextEnvelope;
use kcptun_rs::wire::Segment;
use tokio::io::{
    AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader, DuplexStream,
};
use tokio::net::UdpSocket;
use tokio::process::Command;
use tokio::sync::mpsc;
use tokio::task::JoinHandle;
use tokio::time::{interval, timeout};

include!(concat!(env!("OUT_DIR"), "/smux_fixture.rs"));

#[path = "support/snappy.rs"]
mod snappy;

use snappy::SnappyIo;

const CONVERSATION: u32 = 0xf172_a93c;
const TEST_TIMEOUT: Duration = Duration::from_secs(8);

fn kcp(conversation: u32) -> io::Result<PacketSession> {
    let mut session = PacketSession::new(
        conversation,
        128,
        128,
        512,
        PlaintextEnvelope::Null,
        Some((10, 3)),
    )?;
    session.set_ack_no_delay(true);
    Ok(session)
}

fn first_conversation(wire: &[u8]) -> Option<u32> {
    let Shard::Data(mut datagram) = Packet::decode(wire)?.shard else {
        return None;
    };
    Some(Segment::decode(&mut datagram)?.conversation)
}

async fn send(socket: &UdpSocket, peer: SocketAddr, packets: Vec<Vec<u8>>) -> io::Result<()> {
    for packet in packets {
        socket.send_to(&packet, peer).await?;
    }
    Ok(())
}

async fn drive_carrier(
    socket: UdpSocket,
    mut route: Option<(SocketAddr, PacketSession)>,
    stream: DuplexStream,
) -> io::Result<()> {
    let (mut local_read, mut local_write) = tokio::io::split(stream);
    let epoch = Instant::now();
    let mut clock = interval(Duration::from_millis(5));
    let mut queued = 0..0;
    let mut application = [0; 8192];
    let mut plaintext = [0; 8192];
    let mut wire = [0; 1500];
    loop {
        if let Some((peer, session)) = &mut route {
            queued.start += session.write(&application[queued.clone()]);
            let now = epoch.elapsed().as_millis() as u64;
            send(&socket, *peer, session.flush(now)?).await?;
            loop {
                let size = session.read(&mut plaintext);
                if size == 0 {
                    break;
                }
                local_write.write_all(&plaintext[..size]).await?;
            }
        }
        tokio::select! {
            _ = clock.tick() => (),
            read = local_read.read(&mut application), if queued.is_empty() => {
                let size = read?;
                if size == 0 {
                    return Ok(());
                }
                queued = 0..size;
            }
            input = socket.recv_from(&mut wire) => {
                let (size, source) = input?;
                if route.is_none() && source.ip().is_loopback()
                    && let Some(conversation) = first_conversation(&wire[..size])
                {
                    route = Some((source, kcp(conversation)?));
                }
                if let Some((peer, session)) = &mut route && *peer == source {
                    let now = epoch.elapsed().as_millis() as u64;
                    send(&socket, *peer, session.input(now, &wire[..size])?).await?;
                }
            }
        }
    }
}

fn start_carrier(
    socket: UdpSocket,
    peer: Option<SocketAddr>,
) -> io::Result<(DuplexStream, JoinHandle<io::Result<()>>)> {
    let route = peer
        .map(|address| kcp(CONVERSATION).map(|session| (address, session)))
        .transpose()?;
    let (stream, driver) = tokio::io::duplex(64 * 1024);
    Ok((stream, tokio::spawn(drive_carrier(socket, route, driver))))
}

fn go_peer(mode: &str, compressed: bool) -> Command {
    let program = env::var_os("KCPTUN_GO_SMUX_PEER").expect("set KCPTUN_GO_SMUX_PEER");
    let mut command = Command::new(program);
    command
        .args([mode, if compressed { "snappy" } else { "raw" }])
        .kill_on_drop(true)
        .stdout(Stdio::piped());
    command
}

async fn echo(
    stream: &mut (impl AsyncRead + AsyncWrite + Unpin),
    length: usize,
    marker: u8,
) -> io::Result<()> {
    let payload: Vec<_> = (0..length)
        .map(|index| marker.wrapping_add((index * 73 + index / 16) as u8))
        .collect();
    stream.write_all(&payload).await?;
    stream.flush().await?;
    let mut returned = vec![0; length];
    stream.read_exact(&mut returned).await?;
    assert_eq!(returned, payload);
    Ok(())
}

async fn rust_client(compressed: bool) {
    timeout(TEST_TIMEOUT, async {
        let mut peer = go_peer("server", compressed)
            .stdin(Stdio::piped())
            .spawn()
            .unwrap();
        let mut lines = BufReader::new(peer.stdout.take().unwrap()).lines();
        let target: SocketAddr = lines.next_line().await.unwrap().unwrap().parse().unwrap();
        assert!(target.ip().is_loopback());
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let (stream, carrier) = start_carrier(socket, Some(target)).unwrap();
        let session = if compressed {
            smux::ClientSession::start(SnappyIo::new(stream))
        } else {
            smux::ClientSession::start(stream)
        };
        let mut first = session.reserve().unwrap().open().await.unwrap();
        let mut second = session.reserve().unwrap().open().await.unwrap();
        tokio::try_join!(echo(&mut first, 497, 17), echo(&mut second, 5719, 103)).unwrap();
        let mut opened = [
            lines.next_line().await.unwrap().unwrap(),
            lines.next_line().await.unwrap().unwrap(),
        ];
        opened.sort();
        assert_eq!(opened, ["opened 3", "opened 5"]);

        first.shutdown().await.unwrap();
        assert_eq!(lines.next_line().await.unwrap().unwrap(), "closed 3");
        echo(&mut second, 117, 209).await.unwrap();
        second.shutdown().await.unwrap();
        assert_eq!(lines.next_line().await.unwrap().unwrap(), "closed 5");
        drop(peer.stdin.take());
        assert!(peer.wait().await.unwrap().success());
        carrier.abort();
    })
    .await
    .expect("Rust SMUX client or pinned Kcptun server stalled");
}

async fn go_client(compressed: bool) {
    timeout(TEST_TIMEOUT, async {
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let target = socket.local_addr().unwrap();
        let (stream, carrier) = start_carrier(socket, None).unwrap();
        let (send_closed, mut closed) = mpsc::channel(2);
        let handle = move |stream| {
            let send_closed = send_closed.clone();
            async move {
                let (mut read, mut write) = tokio::io::split(stream);
                let size = tokio::io::copy(&mut read, &mut write).await.unwrap();
                send_closed.send(size).await.unwrap();
            }
        };
        let server = if compressed {
            tokio::spawn(smux::serve(SnappyIo::new(stream), handle))
        } else {
            tokio::spawn(smux::serve(stream, handle))
        };
        let mut peer = go_peer("client", compressed)
            .arg(target.to_string())
            .stdin(Stdio::piped())
            .spawn()
            .unwrap();
        let mut lines = BufReader::new(peer.stdout.take().unwrap()).lines();
        assert_eq!(lines.next_line().await.unwrap().unwrap(), "closed 3");
        assert_eq!(closed.recv().await.unwrap(), 497);
        peer.stdin
            .as_mut()
            .unwrap()
            .write_all(b"continue\n")
            .await
            .unwrap();
        assert_eq!(lines.next_line().await.unwrap().unwrap(), "echoed 3 5");
        assert_eq!(closed.recv().await.unwrap(), 5719 + 117);
        drop(peer.stdin.take());
        assert!(peer.wait().await.unwrap().success());
        server.abort();
        carrier.abort();
    })
    .await
    .expect("pinned Kcptun client or Rust SMUX server stalled");
}

#[tokio::test]
#[ignore = "requires the pinned Go Kcptun peer; see README.md"]
async fn native_smux_opens_two_streams_on_the_pinned_kcptun_server() {
    rust_client(false).await;
}

#[tokio::test]
#[ignore = "requires the pinned Go Kcptun peer; see README.md"]
async fn pinned_kcptun_client_opens_two_streams_on_the_native_smux_server() {
    go_client(false).await;
}

#[tokio::test]
#[ignore = "requires the pinned Go Kcptun peer; see README.md"]
async fn native_smux_over_snappy_interoperates_with_the_default_kcptun_server() {
    rust_client(true).await;
}

#[tokio::test]
#[ignore = "requires the pinned Go Kcptun peer; see README.md"]
async fn default_kcptun_client_interoperates_with_native_snappy_and_smux() {
    go_client(true).await;
}
