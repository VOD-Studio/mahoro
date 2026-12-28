use std::collections::HashMap;
use std::env;
use std::io;
use std::net::SocketAddr;
use std::num::{NonZeroU16, NonZeroUsize};
use std::process::Stdio;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use mahoro_kcptun::carrier::PacketSession;
use mahoro_kcptun::fec::{Packet, Shard};
use mahoro_kcptun::packet::{PacketEnvelope, PlaintextEnvelope};
use mahoro_kcptun::udp::{KcpListener, KcpStream, UdpStreamOptions};
use mahoro_kcptun::wire::Segment;
use mahoro_kcptun_snappy::{Decoder, SnappyIo};
use tokio::io::{
    AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader, DuplexStream,
    Lines,
};
use tokio::net::UdpSocket;
use tokio::process::{Child, ChildStdout, Command};
use tokio::sync::{Notify, mpsc};
use tokio::task::JoinHandle;
use tokio::time::{advance, interval, sleep, timeout};

use crate::smux;

const CONVERSATION: u32 = 0xf172_a93c;
const TEST_TIMEOUT: Duration = Duration::from_secs(8);
const KCPTUN_FRAME_SIZE: NonZeroU16 = NonZeroU16::new(8192).unwrap();
const PING_INTERVAL: Duration = Duration::from_secs(10);
const NOP_HEADER: [u8; 8] = [1, 3, 0, 0, 0, 0, 0, 0];
const UDP_FIXTURE_KEY: &[u8] = b"async-kcptun-fixture";
const LARGE_ECHO: usize = 196_627;

#[derive(Default)]
struct WireTrace {
    received: Vec<u8>,
    sent: Vec<u8>,
}

fn configured_options() -> smux::KcptunOptions {
    smux::KcptunOptions {
        version: 1,
        keep_alive_seconds: PING_INTERVAL.as_secs() as i64,
        max_frame_size: KCPTUN_FRAME_SIZE.get().into(),
        receive_buffer: 4_194_304,
        stream_buffer: 2_097_152,
    }
}

fn kcptun_options() -> smux::SessionOptions {
    configured_options().session().unwrap()
}

fn v2_options(stream_window: i64) -> smux::SessionOptions {
    smux::KcptunOptions {
        version: 2,
        stream_buffer: stream_window,
        ..configured_options()
    }
    .session()
    .unwrap()
}

#[test]
fn checks_kcptun_session_options_in_pinned_order_after_duration_conversion() {
    let mut options = smux::KcptunOptions {
        version: -1,
        keep_alive_seconds: 1 << 55,
        max_frame_size: 65536,
        receive_buffer: -1,
        stream_buffer: -1,
    };
    let error = |options: smux::KcptunOptions| options.session().unwrap_err().to_string();
    assert_eq!(error(options), "unsupported protocol version");
    options.version = 1;
    assert_eq!(error(options), "keep-alive interval must be positive");
    options.keep_alive_seconds = -1;
    assert_eq!(error(options), "keep-alive interval must be positive");
    options.keep_alive_seconds = 1 << 32;
    assert_eq!(
        error(options),
        "keep-alive timeout must be larger than keep-alive interval"
    );
    options.keep_alive_seconds = (1 << 55) + 30;
    assert_eq!(
        error(options),
        "max frame size must not be larger than 65535"
    );
    options.max_frame_size = -2;
    assert_eq!(error(options), "max frame size must be positive");
    options.max_frame_size = 65535;
    assert_eq!(error(options), "max receive buffer must be positive");
    options.receive_buffer = 1;
    assert_eq!(error(options), "max stream buffer must be positive");
    options.stream_buffer = 1;
    assert_eq!(options.session().unwrap().max_frame_size.get(), 65535);
}

#[tokio::test(start_paused = true)]
async fn v2_reports_consumed_bytes_on_initial_read_and_at_half_window() {
    let (carrier, mut remote) = tokio::io::duplex(128);
    let session = smux::ClientSession::start_with_options(carrier, v2_options(8));
    let mut child = session.open_stream().await.unwrap();
    let mut header = [0; 8];
    remote.read_exact(&mut header).await.unwrap();
    assert_eq!(header, [2, 0, 0, 0, 3, 0, 0, 0]);
    remote
        .write_all(b"\x02\x02\x08\0\x03\0\0\0abcdefgh")
        .await
        .unwrap();

    assert_eq!(child.read_u8().await.unwrap(), b'a');
    let mut update = [0; 16];
    remote.read_exact(&mut update).await.unwrap();
    assert_eq!(update, [2, 4, 8, 0, 3, 0, 0, 0, 1, 0, 0, 0, 8, 0, 0, 0]);
    let mut part = [0; 3];
    child.read_exact(&mut part).await.unwrap();
    assert_eq!(&part, b"bcd");
    assert!(
        timeout(Duration::from_millis(1), remote.read_u8())
            .await
            .is_err()
    );

    assert_eq!(child.read_u8().await.unwrap(), b'e');
    remote.read_exact(&mut update).await.unwrap();
    assert_eq!(update, [2, 4, 8, 0, 3, 0, 0, 0, 5, 0, 0, 0, 8, 0, 0, 0]);
    child.read_exact(&mut part).await.unwrap();
    assert_eq!(&part, b"fgh");
    child.shutdown().await.unwrap();
    remote.read_exact(&mut header).await.unwrap();
    assert_eq!(header, [2, 1, 0, 0, 3, 0, 0, 0]);
}

#[tokio::test(start_paused = true)]
async fn v2_initial_credit_and_fin_bound_an_independent_writer() {
    let (carrier, mut remote) = tokio::io::duplex(512 * 1024);
    let session = smux::ClientSession::start_with_options(carrier, v2_options(8));
    let mut child = session.open_stream().await.unwrap();
    let payload = vec![0x84; 262_145];
    let mut write = tokio::spawn(async move {
        let error = child.write_all(&payload).await.unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::BrokenPipe);
    });
    let mut syn = [0; 8];
    remote.read_exact(&mut syn).await.unwrap();
    assert_eq!(syn, [2, 0, 0, 0, 3, 0, 0, 0]);
    for _ in 0..32 {
        let mut data = [0; 8 + 8192];
        remote.read_exact(&mut data).await.unwrap();
        assert_eq!(data[..8], [2, 2, 0, 32, 3, 0, 0, 0]);
        assert!(data[8..].iter().all(|&byte| byte == 0x84));
    }
    let tick = Duration::from_millis(1);
    assert!(timeout(tick, &mut write).await.is_err());
    assert!(timeout(tick, remote.read_u8()).await.is_err());
    remote.write_all(&[2, 1, 0, 0, 3, 0, 0, 0]).await.unwrap();
    timeout(tick, write).await.unwrap().unwrap();
}

#[test]
fn receive_buffer_limits_match_pinned_validation_order() {
    for (total, stream, message) in [
        (0, -1, "max receive buffer must be positive"),
        (
            2_147_483_648,
            -1,
            "max receive buffer cannot be larger than 2147483647",
        ),
        (10, 0, "max stream buffer must be positive"),
        (
            10,
            11,
            "max stream buffer must not be larger than max receive buffer",
        ),
    ] {
        let error = smux::ReceiveBufferLimit::new(total, stream).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
        assert_eq!(error.to_string(), message);
    }
    assert!(smux::ReceiveBufferLimit::new(2_147_483_647, 2_147_483_647).is_ok());
}

#[tokio::test(start_paused = true)]
async fn v1_receives_one_final_frame_and_reopens_at_positive_session_credit() {
    let (carrier, mut remote) = tokio::io::duplex(128);
    let options = smux::SessionOptions {
        receive_limit: Some(smux::ReceiveBufferLimit::new(10, 2).unwrap()),
        ..smux::SessionOptions::default()
    };
    let session = smux::ClientSession::start_with_options(carrier, options);
    let mut first: smux::ClientStream = session.open_stream().await.unwrap();
    let mut second = session.open_stream().await.unwrap();
    let mut header = [0; 8];
    remote.read_exact(&mut header).await.unwrap();
    assert_eq!(header, [1, 0, 0, 0, 3, 0, 0, 0]);
    remote.read_exact(&mut header).await.unwrap();
    assert_eq!(header, [1, 0, 0, 0, 5, 0, 0, 0]);

    remote.write_all(&[1, 2, 12, 0, 3, 0, 0, 0]).await.unwrap();
    remote.write_all(b"abcdefghijkl").await.unwrap();
    remote
        .write_all(&[1, 2, 1, 0, 5, 0, 0, 0, b'S'])
        .await
        .unwrap();
    let deadline = Duration::from_millis(1);
    assert!(timeout(deadline, second.read_u8()).await.is_err());
    let mut initial = [0; 2];
    timeout(deadline, first.read_exact(&mut initial))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&initial, b"ab");
    assert!(timeout(deadline, second.read_u8()).await.is_err());
    assert_eq!(
        timeout(deadline, first.read_u8()).await.unwrap().unwrap(),
        b'c'
    );
    assert_eq!(
        timeout(deadline, second.read_u8()).await.unwrap().unwrap(),
        b'S'
    );
    let mut rest = [0; 9];
    first.read_exact(&mut rest).await.unwrap();
    assert_eq!(&rest, b"defghijkl");
}

#[tokio::test]
#[ignore = "requires the pinned Go Kcptun peer; see mahoro-kcptun/SMUX.md"]
async fn pinned_v1_preserves_the_same_session_credit_boundary() {
    let output = timeout(TEST_TIMEOUT, go_peer("receive-buffer", false).output())
        .await
        .expect("pinned SMUX receive-buffer probe stalled")
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(output.stdout, b"resumed at positive receive credit\n");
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
    let mut returned = vec![0; length];
    let (mut read, mut write) = tokio::io::split(stream);
    tokio::try_join!(
        async {
            write.write_all(&payload).await?;
            write.flush().await
        },
        read.read_exact(&mut returned),
    )?;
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
        socket.connect(target).await.unwrap();
        let stream = KcpStream::start(
            socket,
            kcp(CONVERSATION).unwrap(),
            UdpStreamOptions::default(),
        )
        .unwrap();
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
#[ignore = "requires the pinned Go Kcptun peer; see mahoro-kcptun/SMUX.md"]
async fn native_smux_opens_two_streams_on_the_pinned_kcptun_server() {
    rust_client(false).await;
}

#[tokio::test]
#[ignore = "requires the pinned Go Kcptun peer; see mahoro-kcptun/SMUX.md"]
async fn pinned_kcptun_client_opens_two_streams_on_the_native_smux_server() {
    go_client(false).await;
}

#[tokio::test]
#[ignore = "requires the pinned Go Kcptun peer; see mahoro-kcptun/SMUX.md"]
async fn native_smux_over_snappy_interoperates_with_the_default_kcptun_server() {
    rust_client(true).await;
}

#[tokio::test]
#[ignore = "requires the pinned Go Kcptun peer; see mahoro-kcptun/SMUX.md"]
async fn default_kcptun_client_interoperates_with_native_snappy_and_smux() {
    go_client(true).await;
}

async fn connect_aes(target: SocketAddr, with_fec: bool) -> KcpStream {
    assert!(target.ip().is_loopback());
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    socket.connect(target).await.unwrap();
    let envelope = PacketEnvelope::from_crypt("aes", UDP_FIXTURE_KEY).unwrap();
    let mut packet_session = PacketSession::new(
        CONVERSATION,
        1350,
        128,
        512,
        envelope,
        with_fec.then_some((10, 3)),
    )
    .unwrap();
    packet_session.tune_retransmission(false, 30, 2);
    KcpStream::start(socket, packet_session, UdpStreamOptions::default()).unwrap()
}

async fn connected_aes_echo(with_fec: bool) {
    timeout(TEST_TIMEOUT, async {
        let mode = if with_fec {
            "connected-aes-server"
        } else {
            "connected-aes-no-fec-server"
        };
        let mut peer = go_peer(mode, with_fec)
            .stdin(Stdio::piped())
            .spawn()
            .unwrap();
        let mut lines = BufReader::new(peer.stdout.take().unwrap()).lines();
        let target = lines.next_line().await.unwrap().unwrap().parse().unwrap();
        let stream = connect_aes(target, with_fec).await;
        let session = if with_fec {
            smux::ClientSession::start_with_options(SnappyIo::new(stream), kcptun_options())
        } else {
            smux::ClientSession::start_with_options(stream, kcptun_options())
        };
        let mut child = session.reserve().unwrap().open().await.unwrap();
        echo(&mut child, 497, 17).await.unwrap();
        assert_eq!(lines.next_line().await.unwrap().unwrap(), "opened 3");
        echo(&mut child, LARGE_ECHO, 103).await.unwrap();
        child.shutdown().await.unwrap();
        assert_eq!(lines.next_line().await.unwrap().unwrap(), "closed 3");
        drop(peer.stdin.take());
        assert!(peer.wait().await.unwrap().success());
    })
    .await
    .expect("connected AES carrier or pinned Kcptun server stalled");
}

#[tokio::test]
#[ignore = "requires the pinned Go Kcptun peer; see mahoro-kcptun/SMUX.md"]
async fn connected_aes_carrier_echoes_through_pinned_kcptun_default_fec_and_snappy() {
    connected_aes_echo(true).await;
}

#[tokio::test]
#[ignore = "requires the pinned Go Kcptun peer; see mahoro-kcptun/SMUX.md"]
async fn connected_aes_carrier_echoes_through_pinned_kcptun_without_fec() {
    connected_aes_echo(false).await;
}

#[tokio::test]
#[ignore = "requires the pinned Go Kcptun peer; see mahoro-kcptun/SMUX.md"]
async fn pinned_v2_window_resumes_a_paused_child_while_another_child_progresses() {
    timeout(TEST_TIMEOUT, async {
        let mut peer = go_peer("v2-window-server", true)
            .stdin(Stdio::piped())
            .spawn()
            .unwrap();
        let mut lines = BufReader::new(peer.stdout.take().unwrap()).lines();
        let target = lines.next_line().await.unwrap().unwrap().parse().unwrap();
        let carrier = SnappyIo::new(connect_aes(target, true).await);
        let session = smux::ClientSession::start_with_options(carrier, v2_options(8192));
        let mut first = session.open_stream().await.unwrap();
        echo(&mut first, 1, 17).await.unwrap();
        assert_eq!(lines.next_line().await.unwrap().unwrap(), "opened 3");
        assert_eq!(lines.next_line().await.unwrap().unwrap(), "paused 3");

        let payload: Vec<_> = (0usize..16405)
            .map(|index| (index * 73 + 7) as u8)
            .collect();
        let mut response = vec![0; payload.len()];
        let mut second = session.open_stream().await.unwrap();
        {
            let (mut read, mut write) = tokio::io::split(&mut first);
            let send = write.write_all(&payload);
            tokio::pin!(send);
            assert!(
                timeout(Duration::from_millis(100), &mut send)
                    .await
                    .is_err()
            );
            echo(&mut second, 3001, 103).await.unwrap();
            assert_eq!(lines.next_line().await.unwrap().unwrap(), "opened 5");
            peer.stdin
                .as_mut()
                .unwrap()
                .write_all(b"resume\n")
                .await
                .unwrap();
            tokio::try_join!(send, read.read_exact(&mut response)).unwrap();
        }
        assert_eq!(response, payload);
        first.shutdown().await.unwrap();
        assert_eq!(lines.next_line().await.unwrap().unwrap(), "closed 3");
        echo(&mut second, 97, 29).await.unwrap();
        second.shutdown().await.unwrap();
        assert_eq!(lines.next_line().await.unwrap().unwrap(), "closed 5");
        drop(peer.stdin.take());
        assert!(peer.wait().await.unwrap().success());
    })
    .await
    .expect("pinned SMUX v2 window differential stalled");
}

struct ListenerClient {
    child: Child,
    lines: Lines<BufReader<ChildStdout>>,
}

impl ListenerClient {
    fn start(target: SocketAddr, marker: &str) -> Self {
        let mut child = go_peer("listener-client", true)
            .args([target.to_string().as_str(), marker])
            .stdin(Stdio::piped())
            .spawn()
            .unwrap();
        let lines = BufReader::new(child.stdout.take().unwrap()).lines();
        Self { child, lines }
    }

    async fn address(&mut self, status: &str) -> SocketAddr {
        self.lines
            .next_line()
            .await
            .unwrap()
            .unwrap()
            .strip_prefix(status)
            .unwrap()
            .parse()
            .unwrap()
    }

    async fn finish(mut self, mut completed: mpsc::Receiver<u64>) {
        self.child
            .stdin
            .as_mut()
            .unwrap()
            .write_all(b"continue\n")
            .await
            .unwrap();
        assert_eq!(self.lines.next_line().await.unwrap().unwrap(), "closed 3");
        assert_eq!(completed.recv().await.unwrap(), (497 + LARGE_ECHO) as u64);
        drop(self.child.stdin.take());
        assert!(self.child.wait().await.unwrap().success());
    }
}

fn serve_listener_stream(stream: KcpStream) -> (JoinHandle<io::Result<()>>, mpsc::Receiver<u64>) {
    let (finished, complete) = mpsc::channel(1);
    let server = tokio::spawn(smux::serve_with_options(
        SnappyIo::new(stream),
        kcptun_options(),
        move |stream| {
            let finished = finished.clone();
            async move {
                let (mut read, mut write) = tokio::io::split(stream);
                let bytes = tokio::io::copy(&mut read, &mut write).await.unwrap();
                finished.send(bytes).await.unwrap();
            }
        },
    ));
    (server, complete)
}

#[tokio::test]
#[ignore = "requires the pinned Go Kcptun peer; see mahoro-kcptun/SMUX.md"]
async fn pinned_default_kcptun_clients_share_a_bounded_native_udp_listener() {
    timeout(TEST_TIMEOUT, async {
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let envelope = PacketEnvelope::from_crypt("aes", UDP_FIXTURE_KEY).unwrap();
        let mut listener = KcpListener::start(
            socket,
            envelope,
            NonZeroUsize::new(2).unwrap(),
            UdpStreamOptions::default(),
            |conversation, envelope| {
                let mut session =
                    PacketSession::new(conversation, 1350, 128, 512, envelope, Some((10, 3)))?;
                session.tune_retransmission(false, 30, 2);
                Ok(session)
            },
        )
        .unwrap();
        let target = listener.local_addr();
        let mut first = ListenerClient::start(target, "a");
        let mut second = ListenerClient::start(target, "b");
        let first_addr = first.address("opening ").await;
        let second_addr = second.address("opening ").await;
        assert_ne!(first_addr, second_addr);
        let mut carriers = HashMap::new();
        for _ in 0..2 {
            let (stream, addr) = listener.accept().await.unwrap();
            assert!(
                carriers
                    .insert(addr, serve_listener_stream(stream))
                    .is_none()
            );
        }
        assert_eq!(first.address("ready ").await, first_addr);
        assert_eq!(second.address("ready ").await, second_addr);
        let (first_task, first_complete) = carriers.remove(&first_addr).unwrap();
        let (second_task, second_complete) = carriers.remove(&second_addr).unwrap();

        let mut third = ListenerClient::start(target, "c");
        let pending_addr = third.address("opening ").await;
        assert!(
            timeout(Duration::from_millis(150), listener.accept())
                .await
                .is_err()
        );
        first.finish(first_complete).await;
        first_task.abort();
        assert!(first_task.await.unwrap_err().is_cancelled());

        let (third_stream, third_addr) = listener.accept().await.unwrap();
        let (third_task, third_complete) = serve_listener_stream(third_stream);
        assert_eq!(third_addr, pending_addr);
        assert_eq!(third.address("ready ").await, third_addr);
        assert_ne!(third_addr, second_addr);
        tokio::join!(second.finish(second_complete), third.finish(third_complete));
        listener.close().await.unwrap();
        assert!(second_task.await.unwrap().is_err());
        assert!(third_task.await.unwrap().is_err());
        UdpSocket::bind(target).await.unwrap();
    })
    .await
    .expect("pinned Kcptun clients did not complete the shared listener transfer");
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
#[ignore = "requires the pinned Go Kcptun peer; see mahoro-kcptun/SMUX.md"]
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

async fn read_ping(remote: &mut DuplexStream) {
    let mut header = [0; 8];
    timeout(Duration::from_millis(1), remote.read_exact(&mut header))
        .await
        .expect("expected a scheduled SMUX keepalive")
        .unwrap();
    assert_eq!(header, NOP_HEADER);
}

#[tokio::test(start_paused = true)]
async fn native_default_session_stays_open_without_keepalives() {
    let (carrier, mut remote) = tokio::io::duplex(64);
    let mut stream = smux::open_single(carrier).await.unwrap();
    let mut header = [0; 8];
    remote.read_exact(&mut header).await.unwrap();
    assert_eq!(header, [1, 0, 0, 0, 3, 0, 0, 0]);
    advance(Duration::from_secs(61)).await;
    assert!(
        timeout(Duration::from_millis(1), remote.read_exact(&mut header))
            .await
            .is_err()
    );
    remote
        .write_all(&[1, 2, 1, 0, 3, 0, 0, 0, b'x'])
        .await
        .unwrap();
    assert_eq!(stream.read_u8().await.unwrap(), b'x');
}

#[tokio::test(start_paused = true)]
async fn aborted_carrier_releases_stream_readers_and_blocked_upstreams() {
    for _ in 0..64 {
        let (carrier, mut remote) = tokio::io::duplex(64);
        let (tx, mut rx) = mpsc::unbounded_channel();
        let server = tokio::spawn(smux::serve(carrier, move |mut stream| {
            let tx = tx.clone();
            async move {
                tx.send(()).unwrap();
                let _ = stream.read_u8().await;
                std::future::pending::<()>().await;
                drop(tx);
            }
        }));
        remote.write_all(&[1, 0, 0, 0, 3, 0, 0, 0]).await.unwrap();
        assert_eq!(timeout(TEST_TIMEOUT, rx.recv()).await.unwrap(), Some(()));
        server.abort();
        assert!(server.await.unwrap_err().is_cancelled());
        assert_eq!(
            timeout(Duration::from_millis(1), rx.recv()).await.unwrap(),
            None
        );
    }
}

#[tokio::test(start_paused = true)]
async fn carrier_eof_allows_accepted_data_to_drain_before_returning() {
    let (carrier, mut remote) = tokio::io::duplex(64);
    let (tx, mut rx) = mpsc::unbounded_channel();
    let server = tokio::spawn(smux::serve(carrier, move |mut stream| {
        let tx = tx.clone();
        async move {
            sleep(Duration::from_millis(5)).await;
            let mut bytes = Vec::new();
            stream.read_to_end(&mut bytes).await.unwrap();
            tx.send(bytes).unwrap();
        }
    }));
    remote
        .write_all(&[1, 0, 0, 0, 3, 0, 0, 0, 1, 2, 1, 0, 3, 0, 0, 0, 42])
        .await
        .unwrap();
    drop(remote);
    assert_eq!(
        server.await.unwrap().unwrap_err().kind(),
        io::ErrorKind::UnexpectedEof
    );
    assert_eq!(rx.try_recv().unwrap(), [42]);
}

#[tokio::test(start_paused = true)]
async fn open_flood_refuses_only_excess_streams_and_recovers_capacity() {
    let (carrier, mut remote) = tokio::io::duplex(8192);
    let (tx, mut rx) = mpsc::unbounded_channel();
    let server = tokio::spawn(smux::serve(carrier, move |mut stream| {
        let tx = tx.clone();
        async move {
            tx.send(()).unwrap();
            let _ = stream.read_u8().await;
        }
    }));
    let frame = |command, id: u32| {
        let [a, b, c, d] = id.to_le_bytes();
        [1, command, 0, 0, a, b, c, d]
    };
    timeout(TEST_TIMEOUT, async {
        let overflow = smux::MAX_SERVER_STREAMS as u32 + 1;
        for id in 1..overflow {
            remote.write_all(&frame(0, id)).await.unwrap();
            assert_eq!(rx.recv().await, Some(()));
        }
        remote.write_all(&frame(0, 1)).await.unwrap();
        remote.write_all(&frame(0, overflow)).await.unwrap();
        let mut header = [0; 8];
        remote.read_exact(&mut header).await.unwrap();
        assert_eq!(header, frame(1, overflow));
        remote.write_all(&frame(1, 1)).await.unwrap();
        remote.read_exact(&mut header).await.unwrap();
        assert_eq!(header, frame(1, 1));
        remote.write_all(&frame(0, overflow + 1)).await.unwrap();
        assert_eq!(rx.recv().await, Some(()));
        drop(remote);
        assert_eq!(
            server.await.unwrap().unwrap_err().kind(),
            io::ErrorKind::UnexpectedEof
        );
        assert_eq!(rx.recv().await, None);
    })
    .await
    .unwrap();
}

#[tokio::test(start_paused = true)]
async fn server_times_out_at_30_seconds_without_a_received_header() {
    let (carrier, mut remote) = tokio::io::duplex(64);
    let mut server = tokio::spawn(smux::serve_with_options(
        carrier,
        kcptun_options(),
        |_| async {},
    ));
    tokio::task::yield_now().await;
    for _ in 0..2 {
        advance(PING_INTERVAL).await;
        read_ping(&mut remote).await;
    }
    advance(PING_INTERVAL).await;
    assert_eq!(
        timeout(Duration::from_millis(1), &mut server)
            .await
            .unwrap()
            .unwrap()
            .unwrap_err()
            .kind(),
        io::ErrorKind::TimedOut
    );
}

#[tokio::test(start_paused = true)]
async fn client_nop_marks_one_idle_epoch_and_does_not_reset_the_timer() {
    let (carrier, mut remote) = tokio::io::duplex(64);
    let mut stream = smux::open_single_with_options(carrier, kcptun_options())
        .await
        .unwrap();
    let mut header = [0; 8];
    remote.read_exact(&mut header).await.unwrap();
    assert_eq!(header, [1, 0, 0, 0, 3, 0, 0, 0]);
    for _ in 0..2 {
        advance(PING_INTERVAL).await;
        read_ping(&mut remote).await;
    }
    remote.write_all(&NOP_HEADER).await.unwrap();
    tokio::task::yield_now().await;
    for _ in 0..3 {
        advance(PING_INTERVAL).await;
        read_ping(&mut remote).await;
    }
    let mut byte = [0; 1];
    assert!(
        timeout(Duration::from_millis(1), stream.read(&mut byte))
            .await
            .is_err()
    );
    advance(PING_INTERVAL).await;
    assert_eq!(
        timeout(Duration::from_millis(1), stream.read(&mut byte))
            .await
            .unwrap()
            .unwrap(),
        0
    );
    assert_eq!(
        stream.write(b"x").await.unwrap_err().kind(),
        io::ErrorKind::BrokenPipe
    );
}

#[tokio::test(start_paused = true)]
async fn smux_idle_timeout_skips_blocked_receive_queue_and_preserves_data() {
    const FRAME: usize = 32768;
    const FRAMES: usize = 128;
    let (carrier, mut remote) = tokio::io::duplex(FRAME);
    let drain = Arc::new(Notify::new());
    let receive = drain.clone();
    let server = tokio::spawn(smux::serve_with_options(
        carrier,
        kcptun_options(),
        move |mut child| {
            let receive = receive.clone();
            async move {
                receive.notified().await;
                let mut payload = vec![0; FRAME * FRAMES + 1];
                child.read_exact(&mut payload).await.unwrap();
                assert!(payload[..payload.len() - 2].iter().all(|&byte| byte == 42));
                assert_eq!(&payload[payload.len() - 2..], b"ab");
                child.write_all(b"ok").await.unwrap();
                child.flush().await.unwrap();
            }
        },
    ));
    remote.write_all(&[1, 0, 0, 0, 3, 0, 0, 0]).await.unwrap();
    let mut frame = vec![42; 8 + FRAME];
    frame[..8].copy_from_slice(&[1, 2, 0, 128, 3, 0, 0, 0]);
    for _ in 0..FRAMES - 1 {
        remote.write_all(&frame).await.unwrap();
    }
    frame[2..4].copy_from_slice(&[255, 127]);
    remote.write_all(&frame[..frame.len() - 1]).await.unwrap();
    remote
        .write_all(&[1, 2, 2, 0, 3, 0, 0, 0, b'a', b'b'])
        .await
        .unwrap();
    tokio::task::yield_now().await;
    for _ in 0..6 {
        advance(PING_INTERVAL).await;
        read_ping(&mut remote).await;
    }
    drain.notify_one();
    let mut returned = [0; 10];
    timeout(Duration::from_millis(1), remote.read_exact(&mut returned))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(returned, [1, 2, 2, 0, 3, 0, 0, 0, b'o', b'k']);
    server.abort();
}

fn has_keepalive(mut wire: &[u8], compressed: bool) -> bool {
    let mut plain = Vec::new();
    let mut frames = if compressed {
        let mut decoder = Decoder::default();
        while decoder.decode_chunk(&mut wire, &mut plain).unwrap() {}
        plain.as_slice()
    } else {
        wire
    };
    while let Some((header, remaining)) = frames.split_first_chunk::<8>() {
        if *header == NOP_HEADER {
            return true;
        }
        let length = usize::from(u16::from_le_bytes([header[2], header[3]]));
        let Some(next) = remaining.get(length..) else {
            break;
        };
        frames = next;
    }
    false
}

async fn kcptun_keepalive(compressed: bool) {
    timeout(Duration::from_secs(16), async {
        let mut peer = go_peer("keepalive-server", compressed)
            .stdin(Stdio::piped())
            .spawn()
            .unwrap();
        let mut lines = BufReader::new(peer.stdout.take().unwrap()).lines();
        let target: SocketAddr = lines.next_line().await.unwrap().unwrap().parse().unwrap();
        assert!(target.ip().is_loopback());
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let trace = Arc::new(Mutex::new(WireTrace::default()));
        let (carrier, driver) = start_carrier(socket, Some(target), Some(trace.clone())).unwrap();
        let started = Instant::now();
        let session = if compressed {
            smux::ClientSession::start_with_options(SnappyIo::new(carrier), kcptun_options())
        } else {
            smux::ClientSession::start_with_options(carrier, kcptun_options())
        };
        let mut stream = session.reserve().unwrap().open().await.unwrap();
        echo(&mut stream, 497, 17).await.unwrap();
        assert_eq!(lines.next_line().await.unwrap().unwrap(), "opened 3");
        loop {
            {
                let wire = trace.lock().unwrap();
                if has_keepalive(&wire.received, compressed)
                    && has_keepalive(&wire.sent, compressed)
                {
                    break;
                }
            }
            sleep(Duration::from_millis(20)).await;
        }
        assert!(started.elapsed() >= Duration::from_secs(9));
        echo(&mut stream, 117, 209).await.unwrap();
        stream.shutdown().await.unwrap();
        assert_eq!(lines.next_line().await.unwrap().unwrap(), "closed 3");
        drop(peer.stdin.take());
        assert!(peer.wait().await.unwrap().success());
        driver.abort();
    })
    .await
    .expect("pinned Kcptun SMUX keepalive exchange stalled");
}

#[tokio::test]
#[ignore = "requires the pinned Go Kcptun peer; see mahoro-kcptun/SMUX.md"]
async fn pinned_kcptun_and_native_smux_exchange_default_nops_on_an_open_stream() {
    tokio::join!(kcptun_keepalive(false), kcptun_keepalive(true));
}
