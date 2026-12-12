use std::env;
use std::io;
use std::net::SocketAddr;
use std::num::NonZeroU16;
use std::process::Stdio;
use std::sync::{Arc, Mutex};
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
const KCPTUN_FRAME_SIZE: NonZeroU16 = NonZeroU16::new(8192).unwrap();

#[derive(Default)]
struct WireTrace {
    received: Vec<u8>,
    sent: Vec<u8>,
}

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
    trace: Option<Arc<Mutex<WireTrace>>>,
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
                if let Some(trace) = &trace {
                    trace
                        .lock()
                        .unwrap()
                        .received
                        .extend_from_slice(&plaintext[..size]);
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
                if let Some(trace) = &trace {
                    trace.lock().unwrap().sent.extend_from_slice(&application[..size]);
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
    trace: Option<Arc<Mutex<WireTrace>>>,
) -> io::Result<(DuplexStream, JoinHandle<io::Result<()>>)> {
    let route = peer
        .map(|address| kcp(CONVERSATION).map(|session| (address, session)))
        .transpose()?;
    let (stream, driver) = tokio::io::duplex(64 * 1024);
    Ok((
        stream,
        tokio::spawn(drive_carrier(socket, route, driver, trace)),
    ))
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
        let (stream, carrier) = start_carrier(socket, Some(target), None).unwrap();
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
        let (stream, carrier) = start_carrier(socket, None, None).unwrap();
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

fn data_frame_sizes(mut wire: &[u8]) -> Vec<usize> {
    let mut sizes = Vec::new();
    while !wire.is_empty() {
        let (&[version, command, low, high, first, second, third, fourth], rest) =
            wire.split_first_chunk::<8>().expect("complete SMUX header");
        assert_eq!(version, 1);
        let length = usize::from(u16::from_le_bytes([low, high]));
        if command == 2 {
            assert_eq!(u32::from_le_bytes([first, second, third, fourth]), 3);
            sizes.push(length);
        }
        wire = &rest[length..];
    }
    sizes
}

#[tokio::test]
async fn native_client_keeps_default_frames_and_accepts_the_opt_in_limit() {
    timeout(TEST_TIMEOUT, async {
        for opt_in in [false, true] {
            let (carrier, mut remote) = tokio::io::duplex(64 * 1024);
            let session = if opt_in {
                smux::ClientSession::start_with_max_frame_size(carrier, KCPTUN_FRAME_SIZE)
            } else {
                smux::ClientSession::start(carrier)
            };
            let mut stream = session.reserve().unwrap().open().await.unwrap();
            let write_size = if opt_in { 20000 } else { 40000 };
            stream.write_all(&vec![7; write_size]).await.unwrap();
            stream.flush().await.unwrap();
            let mut sizes = Vec::new();
            let mut received = 0;
            while received < write_size {
                let mut header = [0; 8];
                remote.read_exact(&mut header).await.unwrap();
                let length = usize::from(u16::from_le_bytes([header[2], header[3]]));
                if header[1] == 2 {
                    sizes.push(length);
                    received += length;
                }
                let mut data = vec![0; length];
                remote.read_exact(&mut data).await.unwrap();
                assert!(data.iter().all(|&byte| byte == 7));
            }
            let expected: &[usize] = if opt_in {
                &[8192, 8192, 3616]
            } else {
                &[32768, 7232]
            };
            assert_eq!(sizes, expected);
        }
    })
    .await
    .expect("native SMUX frame comparison stalled");
}

#[tokio::test]
#[ignore = "requires the pinned Go Kcptun peer; see README.md"]
async fn pinned_kcptun_and_native_smux_split_large_writes_at_8192_on_the_wire() {
    timeout(TEST_TIMEOUT, async {
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let target = socket.local_addr().unwrap();
        let trace = Arc::new(Mutex::new(WireTrace::default()));
        let (stream, carrier) = start_carrier(socket, None, Some(trace.clone())).unwrap();
        let server = tokio::spawn(smux::serve_with_max_frame_size(
            stream,
            KCPTUN_FRAME_SIZE,
            |mut stream| async move {
                let mut payload = vec![0; 20000];
                stream.read_exact(&mut payload).await.unwrap();
                stream.write_all(&payload).await.unwrap();
                stream.flush().await.unwrap();
            },
        ));
        let mut peer = go_peer("large-client", false)
            .arg(target.to_string())
            .stdin(Stdio::piped())
            .spawn()
            .unwrap();
        let mut lines = BufReader::new(peer.stdout.take().unwrap()).lines();
        assert_eq!(lines.next_line().await.unwrap().unwrap(), "echoed 3");
        {
            let wire = trace.lock().unwrap();
            assert_eq!(data_frame_sizes(&wire.received), [8192, 8192, 3616]);
            assert_eq!(data_frame_sizes(&wire.sent), [8192, 8192, 3616]);
        }
        drop(peer.stdin.take());
        assert!(peer.wait().await.unwrap().success());
        server.abort();
        carrier.abort();
    })
    .await
    .expect("pinned Kcptun SMUX frame comparison stalled");
}
