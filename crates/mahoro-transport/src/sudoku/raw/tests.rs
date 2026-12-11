use super::*;
use crate::socks5::SocksAddr;
use crate::sudoku::session::SessionRequest;
use tokio::io::AsyncWriteExt;

fn options(method: &str, mode: &str, pure_downlink: bool, rotate: bool) -> Options {
    Options {
        key: format!("02{}", "00".repeat(31)),
        method: method.to_owned(),
        table_type: mode.to_owned(),
        custom_tables: if rotate {
            vec!["xpxvvpvv".into(), "vxpvxvvp".into()]
        } else {
            Vec::new()
        },
        padding_min: 3,
        padding_max: 7,
        pure_downlink,
        ..Options::default()
    }
}

const LEGACY_HOST: &str = "[2001:db8::1]:8443";
const LEGACY_ROOT: &str = " //suite-legacy// ";

#[tokio::test]
async fn raw_rejection_replays_probe_and_read_ahead_exactly() {
    for rotate in [false, true] {
        let server = Config::new(
            options("aes-128-gcm", "prefer_entropy", true, rotate),
            Role::Server,
        )
        .unwrap();
        let (mut client, io) = tokio::io::duplex(3000);
        let payload: Vec<_> = (0..1000).map(|n| (n * 11) as u8).collect();
        client.write_all(&payload).await.unwrap();
        client.shutdown().await.unwrap();
        let Err(failure) = server.accept(io).await else {
            panic!("accepted non-Sudoku traffic");
        };
        let mut replay = Vec::new();
        failure
            .fallback
            .unwrap()
            .read_to_end(&mut replay)
            .await
            .unwrap();
        assert_eq!(replay, payload);
    }
}

#[tokio::test]
async fn legacy_mask_rejection_replays_the_pinned_daemon_bytes() {
    let valid = b"GET / HTTP/1.1\r\nHost: example.net\r\n\r\n";
    let invalid = b"POSTbad / HTTP/1.1\r\nHost: example.net\r\n\r\nextra";
    let truncated = b"GET / HTTP/1.1\r\nHost: incomplete";
    let long_line = format!("GET / HTTP/1.1\r\nX: {}\r\n\r\nextra", "a".repeat(4095));
    let plain = b"plain payload\n";
    for rotate in [false, true] {
        let server = Config::new(
            options("chacha20-poly1305", "prefer_entropy", true, rotate),
            Role::Server,
        )
        .unwrap();
        for (wire, expected) in [
            (&valid[..], &valid[..]),
            (&invalid[..], &invalid[..]),
            (&truncated[..], &b"GET / HTTP/1.1\r\n"[..]),
            (
                long_line.as_bytes(),
                &b"GET / HTTP/1.1\r\naa\r\n\r\nextra"[..],
            ),
            (&plain[..], &plain[..]),
        ] {
            let (mut client, io) = tokio::io::duplex(8192);
            client.write_all(wire).await.unwrap();
            client.shutdown().await.unwrap();
            let Err(rejected) = server.accept_legacy(io).await else {
                panic!("accepted a plain HTTP request as Sudoku");
            };
            let mut replay = Vec::new();
            rejected
                .fallback
                .unwrap()
                .read_to_end(&mut replay)
                .await
                .unwrap();
            assert_eq!(replay, expected);
        }
    }
}

#[tokio::test(start_paused = true)]
async fn legacy_mask_timeout_replays_complete_lines_and_leaves_the_carrier_open() {
    let server = Config::new(options("none", "prefer_entropy", true, false), Role::Server).unwrap();
    let (mut client, io) = tokio::io::duplex(128);
    client
        .write_all(b"GET / HTTP/1.1\r\nHost: partial")
        .await
        .unwrap();
    let Err(rejected) = server.accept_legacy(io).await else {
        panic!("accepted an incomplete HTTP request as Sudoku");
    };
    assert_eq!(rejected.error.kind(), io::ErrorKind::TimedOut);
    client.write_all(b"late suffix").await.unwrap();
    client.shutdown().await.unwrap();
    let mut replay = Vec::new();
    rejected
        .fallback
        .unwrap()
        .read_to_end(&mut replay)
        .await
        .unwrap();
    assert_eq!(replay, b"GET / HTTP/1.1\r\nlate suffix");
}

async fn reply_to_request(io: impl AsyncRead + AsyncWrite + Unpin, config: &Config, legacy: bool) {
    let (mut stream, user) = if legacy {
        config.accept_legacy(io).await
    } else {
        config.accept(io).await
    }
    .unwrap();
    assert_eq!(user, kip::user_hash(&config.options.key));
    let request = SessionRequest::read(&mut stream).await.unwrap();
    assert_eq!(
        request,
        SessionRequest::Tcp(SocksAddr::parse_host_port("example.test", 443))
    );
    let mut payload = [0; 7];
    stream.read_exact(&mut payload).await.unwrap();
    assert_eq!(&payload, b"request");
    stream.write_all(b"response").await.unwrap();
    stream.flush().await.unwrap();
}

async fn make_request(io: impl AsyncRead + AsyncWrite + Unpin, config: &Config, legacy: bool) {
    let mut stream = if legacy {
        config.connect_legacy(io, LEGACY_HOST, LEGACY_ROOT).await
    } else {
        config.connect(io).await
    }
    .unwrap();
    SessionRequest::Tcp(SocksAddr::parse_host_port("example.test", 443))
        .write(&mut stream)
        .await
        .unwrap();
    stream.write_all(b"request").await.unwrap();
    stream.flush().await.unwrap();
    let mut response = [0; 8];
    stream.read_exact(&mut response).await.unwrap();
    assert_eq!(&response, b"response");
    // Keep the receiving half alive until the peer flushes its remaining wire padding.
    let mut trailing = [0];
    assert_eq!(stream.read(&mut trailing).await.unwrap(), 0);
}

#[tokio::test]
async fn negotiates_directional_tables_on_a_fragmented_stream() {
    for (mode, pure) in [
        ("up_ascii_down_entropy", false),
        ("up_entropy_down_ascii", true),
    ] {
        let option = options("chacha20-poly1305", mode, pure, true);
        let client = Config::new(option.clone(), Role::Client).unwrap();
        let server = Config::new(option, Role::Server).unwrap();
        let (left, right) = tokio::io::duplex(29);
        tokio::time::timeout(Duration::from_secs(3), async {
            tokio::join!(
                make_request(left, &client, false),
                reply_to_request(right, &server, false)
            );
        })
        .await
        .unwrap();
    }
}

#[tokio::test]
async fn accepts_fragmented_masked_and_unmasked_sudoku_on_the_same_listener() {
    let option = options("aes-128-gcm", "up_ascii_down_entropy", false, true);
    let client = Config::new(option.clone(), Role::Client).unwrap();
    let server = Config::new(option, Role::Server).unwrap();
    for masked in [true, false] {
        let (left, right) = tokio::io::duplex(13);
        tokio::time::timeout(Duration::from_secs(3), async {
            tokio::join!(
                make_request(left, &client, masked),
                reply_to_request(right, &server, true)
            );
        })
        .await
        .unwrap();
    }
}

#[tokio::test]
#[ignore = "requires the pinned Go Sudoku peer built with the app-cases overlay fixture"]
async fn interoperability_with_full_pinned_raw_sudoku_handshake() {
    pinned_sudoku_interoperability(false).await;
}

#[tokio::test]
#[ignore = "requires the pinned Go Sudoku peer built with the app-cases overlay fixture"]
async fn interoperability_with_pinned_legacy_sudoku_handshake() {
    pinned_sudoku_interoperability(true).await;
}

async fn pinned_sudoku_interoperability(legacy: bool) {
    use std::io::{BufRead, BufReader};
    use std::process::{Command, Stdio};
    use tokio::net::{TcpListener, TcpStream};

    let binary = std::env::var_os("MAHORO_KIP_GO_PEER").expect("set MAHORO_KIP_GO_PEER");
    for (method, mode, pure, rotate) in [
        ("none", "prefer_ascii", true, false),
        ("aes-128-gcm", "up_ascii_down_entropy", false, true),
        ("chacha20-poly1305", "up_entropy_down_ascii", true, true),
    ] {
        let command = |side: &str| {
            let mut command = Command::new(&binary);
            command
                .args(["-test.run=^TestMahoroRawSudokuPeer$", "-test.v"])
                .env("MAHORO_KIP_SIDE", side)
                .env("MAHORO_KIP_METHOD", method)
                .env("MAHORO_SUDOKU_LEGACY", if legacy { "1" } else { "" })
                .env("MAHORO_SUDOKU_TABLE", mode)
                .env("MAHORO_SUDOKU_PACKED", if pure { "" } else { "1" })
                .env("MAHORO_SUDOKU_ROTATE", if rotate { "1" } else { "" });
            command
        };
        let option = options(method, mode, pure, rotate);
        let client = Config::new(option.clone(), Role::Client).unwrap();
        let server = Config::new(option, Role::Server).unwrap();
        let mut peer = command("server").stdout(Stdio::piped()).spawn().unwrap();
        let mut output = BufReader::new(peer.stdout.take().unwrap()).lines();
        let address = output
            .by_ref()
            .map(Result::unwrap)
            .find_map(|line| line.strip_prefix("LISTEN ").map(str::to_owned))
            .expect("pinned server is listening");
        tokio::time::timeout(Duration::from_secs(5), async {
            make_request(TcpStream::connect(address).await.unwrap(), &client, legacy).await;
        })
        .await
        .unwrap();
        let status = peer.wait().unwrap();
        assert!(
            status.success(),
            "pinned server {method} {mode}: {}",
            output.collect::<Result<Vec<_>, _>>().unwrap().join("\n")
        );

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mut peer = command("client")
            .env(
                "MAHORO_KIP_ADDR",
                listener.local_addr().unwrap().to_string(),
            )
            .spawn()
            .unwrap();
        tokio::time::timeout(Duration::from_secs(5), async {
            let (io, _) = listener.accept().await.unwrap();
            reply_to_request(io, &server, legacy).await;
        })
        .await
        .unwrap();
        assert!(
            peer.wait().unwrap().success(),
            "pinned client {method} {mode}"
        );
    }
}
