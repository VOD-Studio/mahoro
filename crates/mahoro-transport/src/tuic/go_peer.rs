//! The pinned TUIC server from `rust/app-cases/fixtures/tuic-peer.go`, for interop tests.

use std::io::{self, BufRead, BufReader};
use std::net::SocketAddr;
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

use quinn_jls::crypto::rustls::{QuicClientConfig, mihomo_quic_provider};
use quinn_jls::rustls::{self, pki_types::CertificateDer};
use quinn_jls::{ClientConfig, Endpoint};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

use super::types::{Dialed, lock};

pub(crate) struct GoPeer {
    child: Child,
    address: SocketAddr,
    client: ClientConfig,
    events: Arc<Mutex<Vec<String>>>,
}

impl GoPeer {
    pub(crate) fn start(bind: &str) -> Self {
        let executable = std::env::var_os("MAHORO_TUIC_PEER").expect("Go TUIC peer executable");
        let mut child = Command::new(executable)
            .arg(bind)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        let mut lines = BufReader::new(child.stdout.take().unwrap()).lines();
        let address = lines.next().unwrap().unwrap().parse().unwrap();
        let certificate = hex::decode(lines.next().unwrap().unwrap()).unwrap();
        let events = Arc::new(Mutex::new(Vec::new()));
        let sink = events.clone();
        thread::spawn(move || {
            for line in lines.map_while(Result::ok) {
                lock(&sink).push(line);
            }
        });
        let mut roots = rustls::RootCertStore::empty();
        roots.add(CertificateDer::from(certificate)).unwrap();
        let mut tls = rustls::ClientConfig::builder_with_provider(mihomo_quic_provider())
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth();
        tls.alpn_protocols = vec![b"h3".to_vec()];
        let client = ClientConfig::new(Arc::new(QuicClientConfig::try_from(tls).unwrap()));
        Self {
            child,
            address,
            client,
            events,
        }
    }

    pub(crate) async fn dial(&self, dials: &AtomicUsize) -> io::Result<Dialed> {
        dials.fetch_add(1, Ordering::SeqCst);
        let bind = if self.address.is_ipv4() {
            "127.0.0.1:0"
        } else {
            "[::1]:0"
        };
        let endpoint = Endpoint::client(bind.parse().unwrap())?;
        let connection = endpoint
            .connect_with(self.client.clone(), self.address, "localhost")
            .map_err(io::Error::other)?
            .await
            .map_err(io::Error::other)?;
        Ok(Dialed {
            endpoint,
            connection,
        })
    }

    pub(crate) fn events(&self, prefix: &str) -> Vec<String> {
        let mut events: Vec<_> = lock(&self.events)
            .iter()
            .filter(|event| event.starts_with(prefix))
            .cloned()
            .collect();
        events.sort();
        events
    }
}

impl Drop for GoPeer {
    fn drop(&mut self) {
        drop(self.child.stdin.take());
        let _ = self.child.wait();
    }
}

pub(crate) fn pattern(len: usize, seed: u8) -> Vec<u8> {
    (0..len)
        .map(|index| (index as u8).wrapping_mul(31) ^ seed)
        .collect()
}

pub(crate) async fn echo<S: AsyncRead + AsyncWrite + Unpin>(stream: &mut S, payload: &[u8]) {
    let (mut reader, mut writer) = tokio::io::split(stream);
    let (_, received) = tokio::join!(writer.write_all(payload), async {
        let mut received = vec![0; payload.len()];
        reader.read_exact(&mut received).await.unwrap();
        received
    });
    assert!(received == payload);
}

pub(crate) async fn wait_for(peer: &GoPeer, prefix: &str, count: usize) -> Vec<String> {
    for _ in 0..100 {
        let events = peer.events(prefix);
        if events.len() >= count {
            return events;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    peer.events(prefix)
}
