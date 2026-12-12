use std::io::{BufRead, BufReader};
use std::process::{Child, ChildStdout, Command, Stdio};
use std::sync::Arc;
use std::time::Duration;

use base64::{Engine, engine::general_purpose::STANDARD};
use mahoro_tls::client::{TlsClient, TlsClientOptions};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, duplex, split};
use tokio::net::{TcpListener, TcpStream};
use tokio::time::{Instant, timeout};

use super::enrollment::{self, Registry};
use super::{
    APPLICATION_DATA, HANDSHAKE, MirrorConfig, RECOMMENDED_EXPLICIT_NONCE_SUITES, Record, accept,
    accept_with_enrollment, dial,
};

struct GoPeer {
    child: Child,
    output: BufReader<ChildStdout>,
}

impl GoPeer {
    fn start(args: &[&str]) -> Self {
        let executable = std::env::var_os("MAHORO_TLSMIRROR_PEER").unwrap();
        let mut child = Command::new(executable)
            .args(args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        let output = BufReader::new(child.stdout.take().unwrap());
        Self { child, output }
    }

    fn line(&mut self) -> String {
        let mut line = String::new();
        assert_ne!(
            self.output.read_line(&mut line).unwrap(),
            0,
            "Go peer closed"
        );
        line.trim_end().to_owned()
    }

    async fn finish(mut self) {
        tokio::task::spawn_blocking(move || {
            assert_eq!(self.line(), "passed");
            self.child.stdin.take();
            assert!(self.child.wait().unwrap().success());
        })
        .await
        .unwrap();
    }
}

impl Drop for GoPeer {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn config(profile: &str) -> MirrorConfig {
    let mut config = MirrorConfig::new(std::array::from_fn(|index| index as u8));
    if profile != "basic" {
        config.padding = true;
        config.sequence_watermark = true;
        config.first_write_delay = Duration::from_millis(25);
    }
    if profile == "tls12" {
        config.explicit_nonce_cipher_suites = RECOMMENDED_EXPLICIT_NONCE_SUITES.to_vec();
    }
    config
}

fn traffic(role: u8) -> Vec<u8> {
    (0..128 * 1024)
        .map(|index| role.wrapping_add((index ^ (index >> 8) ^ (index >> 16)) as u8))
        .collect()
}

async fn exchange(
    stream: &mut (impl AsyncRead + AsyncWrite + Unpin),
    local: u8,
    remote: u8,
    first_write_delay: Duration,
) {
    let (mut read, mut write) = split(stream);
    let mut incoming = vec![0; 128 * 1024];
    let outgoing = traffic(local);
    tokio::try_join!(read.read_exact(&mut incoming), async {
        let (first, remaining) = outgoing.split_at(256);
        let started = Instant::now();
        write.write_all(first).await?;
        write.flush().await?;
        assert!(started.elapsed() >= first_write_delay);
        write.write_all(remaining).await?;
        write.flush().await
    })
    .unwrap();
    assert_eq!(incoming, traffic(remote));
}

fn cover(profile: &str) -> (GoPeer, String, TlsClientOptions) {
    let mut peer = GoPeer::start(&["cover", profile]);
    let address = peer.line();
    let certificate = String::from_utf8(STANDARD.decode(peer.line()).unwrap()).unwrap();
    let options = TlsClientOptions {
        custom_ca_pems: vec![certificate],
        disable_embed_ca: true,
        ..TlsClientOptions::default()
    };
    (peer, address, options)
}

#[tokio::test]
#[ignore = "requires the pinned Go TLSMirror peer in MAHORO_TLSMIRROR_PEER"]
async fn interoperates_with_pinned_go_in_both_directions() {
    for profile in ["basic", "watermark", "tls12"] {
        let (_cover, upstream, options) = cover(profile);
        let configuration = config(profile);
        let first_write_delay = configuration.first_write_delay;
        timeout(Duration::from_secs(16), async {
            let mut go_server = GoPeer::start(&["server", profile, &upstream]);
            let mut rust_client = dial(
                TcpStream::connect(go_server.line()).await.unwrap(),
                &options,
                "localhost",
                configuration.clone(),
            )
            .await
            .unwrap();
            exchange(&mut rust_client, b'C', b'S', first_write_delay).await;
            go_server.finish().await;
            eprintln!("{profile}: Rust client to Go server passed");

            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let go_client = GoPeer::start(&[
                "client",
                profile,
                &listener.local_addr().unwrap().to_string(),
            ]);
            let (carrier, _) = listener.accept().await.unwrap();
            let forward = TcpStream::connect(upstream).await.unwrap();
            let mut rust_server = accept(carrier, forward, configuration).await.unwrap();
            exchange(&mut rust_server, b'S', b'C', first_write_delay).await;
            go_client.finish().await;
            eprintln!("{profile}: Go client to Rust server passed");
        })
        .await
        .unwrap_or_else(|_| panic!("timed out in {profile} profile"));
    }
}

#[tokio::test]
#[ignore = "requires the pinned Go TLSMirror peer in MAHORO_TLSMIRROR_PEER"]
async fn flush_and_read_resume_on_the_same_carrier_after_a_deadline() {
    let (_cover, upstream, options) = cover("watermark");
    let mut configuration = config("watermark");
    configuration.first_write_delay = Duration::from_millis(100);
    timeout(Duration::from_secs(10), async {
        let mut go_server = GoPeer::start(&["deadline-server", "watermark", &upstream]);
        let mut client = dial(
            TcpStream::connect(go_server.line()).await.unwrap(),
            &options,
            "localhost",
            configuration,
        )
        .await
        .unwrap();
        client.write_all(b"a").await.unwrap();
        assert!(
            timeout(Duration::from_millis(10), client.flush())
                .await
                .is_err()
        );
        client.flush().await.unwrap();

        let go_server = tokio::task::spawn_blocking(move || {
            assert_eq!(go_server.line(), "read deadline expired");
            go_server
        })
        .await
        .unwrap();
        let mut reply = [0; 7];
        assert!(
            timeout(Duration::from_millis(10), client.read(&mut reply))
                .await
                .is_err()
        );
        client.write_all(b"b").await.unwrap();
        client.flush().await.unwrap();
        client.read_exact(&mut reply).await.unwrap();
        assert_eq!(&reply, b"resumed");
        go_server.finish().await;
    })
    .await
    .unwrap();
}

#[tokio::test]
#[ignore = "requires the pinned Go TLSMirror peer in MAHORO_TLSMIRROR_PEER"]
async fn interoperates_with_pinned_go_enrollment_in_both_directions() {
    let (_cover, upstream, options) = cover("enrolled");
    let configuration = config("enrolled");
    let primary_key = configuration.primary_key;
    let identifier = enrollment::server_identifier(&primary_key);
    let delay = configuration.first_write_delay;
    timeout(Duration::from_secs(16), async {
        let mut go_server = GoPeer::start(&["server", "enrolled", &upstream]);
        let mut rust_client = dial(
            TcpStream::connect(go_server.line()).await.unwrap(),
            &options,
            "localhost",
            configuration.clone(),
        )
        .await
        .unwrap();
        let control = go_server.line();
        let randoms = rust_client.handshake_randoms().unwrap();
        let mut wrong = randoms;
        wrong.client[0] ^= 1;
        let error = enrollment::verify(
            TcpStream::connect(&control).await.unwrap(),
            &identifier,
            wrong,
        )
        .await
        .unwrap_err();
        assert_eq!(error.to_string(), "tlsmirror: connection enrollment failed");
        enrollment::verify(
            TcpStream::connect(control).await.unwrap(),
            &identifier,
            randoms,
        )
        .await
        .unwrap();
        exchange(&mut rust_client, b'C', b'S', delay).await;
        go_server.finish().await;
        eprintln!("Rust enrollment client to Go server passed");

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let control = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let go_client = GoPeer::start(&[
            "client",
            "enrolled",
            &listener.local_addr().unwrap().to_string(),
            &control.local_addr().unwrap().to_string(),
        ]);
        let registry = Arc::new(Registry::default());
        let registered = registry.clone();
        let server = tokio::spawn(async move {
            let (control, _) = control.accept().await.unwrap();
            enrollment::serve(control, registered, primary_key).await
        });
        let (carrier, _) = listener.accept().await.unwrap();
        let forward = TcpStream::connect(upstream).await.unwrap();
        let mut rust_server =
            accept_with_enrollment(carrier, forward, configuration, registry.clone())
                .await
                .unwrap();
        exchange(&mut rust_server, b'S', b'C', delay).await;
        let randoms = rust_server.handshake_randoms().unwrap();
        go_client.finish().await;
        let mut end = Vec::new();
        rust_server.read_to_end(&mut end).await.unwrap();
        assert!(end.is_empty());
        server.await.unwrap().unwrap();
        let (client, control) = duplex(4096);
        let server = tokio::spawn(enrollment::serve(control, registry, primary_key));
        let error = enrollment::verify(client, &identifier, randoms)
            .await
            .unwrap_err();
        assert_eq!(error.to_string(), "tlsmirror: connection enrollment failed");
        server.await.unwrap().unwrap();
        eprintln!("Go enrollment client to Rust server and cleanup passed");
    })
    .await
    .unwrap();
}

#[tokio::test]
#[ignore = "requires the pinned Go TLSMirror peer in MAHORO_TLSMIRROR_PEER"]
async fn forwards_ordinary_tls_to_the_cover_server_without_authentication() {
    for profile in ["watermark", "tls12"] {
        let (_cover, upstream, options) = cover(profile);
        timeout(Duration::from_secs(10), async {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let address = listener.local_addr().unwrap();
            let relay = tokio::spawn(async move {
                let (socket, _) = listener.accept().await.unwrap();
                let forward = TcpStream::connect(upstream).await.unwrap();
                accept(socket, forward, config(profile)).await
            });
            let client = TlsClient::new(&options).unwrap();
            let mut stream = client
                .connect(TcpStream::connect(address).await.unwrap(), "localhost")
                .await
                .unwrap();
            let message = b"ordinary TLS traffic sent directly to the cover service";
            let mut reply = vec![0; message.len()];
            stream.write_all(message).await.unwrap();
            stream.read_exact(&mut reply).await.unwrap();
            assert_eq!(reply, message);
            assert!(!relay.is_finished());
            stream.shutdown().await.unwrap();
            drop(stream);
            assert!(relay.await.unwrap().is_err());
        })
        .await
        .unwrap_or_else(|_| panic!("ordinary TLS forwarding timed out in {profile} profile"));
    }
}

#[tokio::test]
async fn forwards_fragmented_handshakes_and_fallback_bytes_once() {
    for kind in [HANDSHAKE, APPLICATION_DATA] {
        timeout(Duration::from_secs(2), async {
            let (mut client, inbound) = duplex(4096);
            let (mut upstream, outbound) = duplex(4096);
            let relay = tokio::spawn(accept(inbound, outbound, config("basic")));

            let mut payload = [0; 38];
            payload[0] = 1;
            let hello = Record::new(kind, [3, 3], &payload).unwrap();
            let (first, rest) = hello.as_bytes().split_at(3);
            client.write_all(first).await.unwrap();
            let mut prefix = [0; 3];
            upstream.read_exact(&mut prefix).await.unwrap();
            assert_eq!(prefix, first);

            let mut tail = rest.to_vec();
            tail.extend_from_slice(&[HANDSHAKE, 3, 3, 0xff, 0xff, 0xaa, 0xbb]);
            client.write_all(&tail).await.unwrap();
            client.shutdown().await.unwrap();
            let mut forwarded = Vec::new();
            upstream.read_to_end(&mut forwarded).await.unwrap();
            assert_eq!(forwarded, tail);
            assert!(relay.await.unwrap().is_err());
        })
        .await
        .unwrap();
    }
}
