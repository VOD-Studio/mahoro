// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

use std::collections::HashMap;
use std::io;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, AtomicU16, AtomicUsize, Ordering::Relaxed};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use mahoro_zerotier_transport::tcpfallback::{Record, read_record};
use mahoro_zerotier_transport::{
    Config, Datagram, Dialer, LogLevel, Stream, TcpFallbackMode, Transport,
};
use tokio::io::{DuplexStream, duplex};
use tokio::sync::{Notify, mpsc};
use tokio::time::advance;

use super::receiver;

type Message = io::Result<(SocketAddr, Vec<u8>)>;

struct Io {
    addr: SocketAddr,
    read: tokio::sync::Mutex<mpsc::UnboundedReceiver<Message>>,
    reject_send: Arc<AtomicBool>,
}

#[async_trait]
impl Datagram for Io {
    fn local_addr(&self) -> io::Result<SocketAddr> {
        Ok(self.addr)
    }
    async fn recv_from(&self, buf: &mut [u8]) -> io::Result<(usize, SocketAddr)> {
        let (remote, bytes) = self
            .read
            .lock()
            .await
            .recv()
            .await
            .ok_or(io::ErrorKind::BrokenPipe)??;
        buf[..bytes.len()].copy_from_slice(&bytes);
        Ok((bytes.len(), remote))
    }
    async fn send_to(&self, data: &[u8], _: SocketAddr) -> io::Result<usize> {
        if self.reject_send.load(Relaxed) {
            return Err(io::Error::other("direct failed"));
        }
        Ok(data.len())
    }
}

#[derive(Default)]
struct Network {
    inputs: Mutex<HashMap<SocketAddr, mpsc::UnboundedSender<Message>>>,
    bind_count: AtomicUsize,
    peer_count: AtomicUsize,
    next: AtomicU16,
    failures: AtomicUsize,
    reject_send: Arc<AtomicBool>,
    relay: Mutex<Option<DuplexStream>>,
    delay_relay: AtomicBool,
    delay_udp: AtomicBool,
    blocked: Notify,
    resume: Notify,
    logs: Mutex<Vec<String>>,
}

impl Network {
    fn config(self: &Arc<Self>) -> Config {
        let network = self.clone();
        Config {
            dialer: Some(self.clone()),
            log: Some(Arc::new(move |level, message| {
                if level == LogLevel::Info {
                    network.logs.lock().unwrap().push(message.to_owned());
                }
            })),
            shared_udp: true,
            tcp_fallback_mode: TcpFallbackMode::Disabled,
            ..Default::default()
        }
    }

    fn socket(&self, addr: SocketAddr) -> Arc<dyn Datagram> {
        let (tx, rx) = mpsc::unbounded_channel();
        self.inputs.lock().unwrap().insert(addr, tx);
        Arc::new(Io {
            addr,
            read: tokio::sync::Mutex::new(rx),
            reject_send: self.reject_send.clone(),
        })
    }

    async fn open(&self, addr: SocketAddr) -> io::Result<Arc<dyn Datagram>> {
        let pending = self.socket(addr);
        if self.delay_udp.swap(false, Relaxed) {
            self.blocked.notify_one();
            self.resume.notified().await;
        }
        Ok(pending)
    }

    fn inject(&self, addr: SocketAddr, message: Message) {
        self.inputs.lock().unwrap()[&addr].send(message).unwrap();
    }
    fn active(&self, addr: SocketAddr) -> bool {
        !self.inputs.lock().unwrap()[&addr].is_closed()
    }
}

#[async_trait]
impl Dialer for Network {
    async fn listen_packet(&self, mut addr: SocketAddr) -> io::Result<Arc<dyn Datagram>> {
        self.bind_count.fetch_add(1, Relaxed);
        if self
            .failures
            .try_update(Relaxed, Relaxed, |n| n.checked_sub(1))
            .is_ok()
        {
            return Err(io::Error::other("bind failed"));
        }
        if addr.port() == 0 {
            addr.set_port(21001 + self.next.fetch_add(1, Relaxed));
        }
        self.open(addr).await
    }
    async fn connect_udp(&self, remote: SocketAddr) -> io::Result<Arc<dyn Datagram>> {
        self.peer_count.fetch_add(1, Relaxed);
        self.open(remote).await
    }
    async fn dial_tcp(&self, address: &str) -> io::Result<Box<dyn Stream>> {
        assert_eq!(address, "127.0.0.1:5000");
        if self.delay_relay.load(Relaxed) {
            self.blocked.notify_one();
            self.resume.notified().await;
        }
        let (stream, peer) = duplex(256);
        *self.relay.lock().unwrap() = Some(peer);
        Ok(Box::new(stream))
    }
}

async fn tick(seconds: u64) {
    advance(Duration::from_secs(seconds)).await;
    tokio::task::yield_now().await;
}

#[tokio::test(start_paused = true)]
async fn prolonged_offline_state_rotates_only_the_dynamic_secondary_pair() {
    for secondary in [0, 24001, -1] {
        let network = Arc::new(Network::default());
        let tr = Transport::new(Config {
            secondary_port: secondary,
            ..network.config()
        })
        .unwrap();
        let (node, _) = receiver();
        node.online.store(true, Relaxed);
        tr.start(node.clone()).await.unwrap();
        let first = tr.local_addresses();
        tick(0).await;
        tick(30).await;
        node.online.store(false, Relaxed);
        for _ in 0..3 {
            tick(30).await;
        }
        assert_eq!(tr.local_addresses(), first);
        tick(30).await;
        let current = tr.local_addresses();
        if secondary == 0 {
            assert_eq!(&current[..2], &first[..2]);
            assert_eq!(current[2].port(), 21003);
            assert_eq!(current[3].port(), 21003);
            assert!(!network.active(first[2]));
        } else {
            assert_eq!(current, first);
        }
        tr.close().unwrap();
        tr.wait().await;
    }
}

#[tokio::test(start_paused = true)]
async fn read_failures_trigger_one_restoration_with_exponential_backoff() {
    let network = Arc::new(Network::default());
    let tr = Transport::new(Config {
        secondary_port: -1,
        ..network.config()
    })
    .unwrap();
    let (node, mut events) = receiver();
    tr.start(node).await.unwrap();
    let old = tr.local_addresses();
    let remote = "[::ffff:10.2.1.1]:1".parse().unwrap();
    network.inject(old[0], Err(io::ErrorKind::TimedOut.into()));
    network.inject(old[0], Ok((remote, vec![1])));
    assert_eq!(
        events.recv().await.unwrap(),
        (0, "10.2.1.1:1".parse().unwrap(), vec![1])
    );
    assert_eq!(network.bind_count.load(Relaxed), 2);
    network.failures.store(7, Relaxed);
    network.inject(old[0], Err(io::ErrorKind::ConnectionReset.into()));
    tick(0).await;
    for (i, delay) in [1u64, 2, 4, 8, 16, 30, 30].into_iter().enumerate() {
        tick(delay - 1).await;
        assert_eq!(network.bind_count.load(Relaxed), i + 3);
        assert_eq!(tr.local_addresses(), vec![old[1]]);
        tick(1).await;
    }
    assert_eq!(network.bind_count.load(Relaxed), 10);
    assert_eq!(tr.local_addresses(), old);
    assert_eq!(
        network.logs.lock().unwrap().as_slice(),
        ["restored shared UDP socket primary IPv4"]
    );
    tr.close().unwrap();
    tr.wait().await;
}

#[tokio::test(start_paused = true)]
async fn connected_udp_expires_after_five_minutes_of_silence_in_either_direction() {
    let network = Arc::new(Network::default());
    let tr = Transport::new(Config {
        shared_udp: false,
        ..network.config()
    })
    .unwrap();
    let (node, mut events) = receiver();
    tr.start(node).await.unwrap();
    let peer = "10.1.2.3:9993".parse().unwrap();
    tr.send(-1, peer, &[1]).await.unwrap();
    tick(299).await;
    tr.send(-1, peer, &[2]).await.unwrap();
    tick(299).await;
    network.inject(peer, Ok((peer, vec![3])));
    assert_eq!(events.recv().await.unwrap(), (-1, peer, vec![3]));
    tick(299).await;
    assert!(network.active(peer));
    tick(1).await;
    assert!(!network.active(peer));
    tr.send(-1, peer, &[4]).await.unwrap();
    assert_eq!(network.peer_count.load(Relaxed), 2);
    tr.close().unwrap();
    tr.wait().await;
}

#[tokio::test(start_paused = true)]
async fn endpoint_cache_evicts_the_least_recently_used_of_1024_peers() {
    let network = Arc::new(Network::default());
    let tr = Transport::new(Config {
        shared_udp: false,
        ..network.config()
    })
    .unwrap();
    tr.start(receiver().0).await.unwrap();
    let addr = |n| SocketAddr::from(([10, 1, 2, 3], n));
    for peer in 1..=1024 {
        tr.send(-1, addr(peer), &[1]).await.unwrap();
        advance(Duration::from_millis(1)).await;
    }
    tr.send(-1, addr(1), &[2]).await.unwrap();
    tr.send(-1, addr(1025), &[3]).await.unwrap();
    tick(0).await;
    assert_eq!(network.peer_count.load(Relaxed), 1025);
    assert!(network.active(addr(1)));
    assert!(!network.active(addr(2)));
    assert!(network.active(addr(1025)));
    tr.close().unwrap();
    tr.wait().await;
}

#[tokio::test(start_paused = true)]
async fn automatic_fallback_masks_udp_failure_only_when_the_record_is_queued() {
    for delay in [false, true] {
        let network = Arc::new(Network::default());
        network.reject_send.store(true, Relaxed);
        network.delay_relay.store(delay, Relaxed);
        let tr = Transport::new(Config {
            tcp_fallback_mode: TcpFallbackMode::Auto,
            tcp_fallback_relay: "127.0.0.1:5000".into(),
            ..network.config()
        })
        .unwrap();
        let (node, mut events) = receiver();
        tr.start(node).await.unwrap();
        // This injected dialer never opens a physical socket.
        let endpoint = "8.1.2.3:9993".parse().unwrap();
        let send = || tr.send(0, endpoint, b"outbound physical packet");
        tick(59).await;
        assert_eq!(send().await.unwrap_err().to_string(), "direct failed");
        tick(4).await;
        assert_eq!(send().await.unwrap_err().to_string(), "direct failed");
        if delay {
            network.blocked.notified().await;
        } else {
            tick(0).await;
            let mut relay = network.relay.lock().unwrap().take().unwrap();
            assert_eq!(read_record(&mut relay).await.unwrap(), Record::Hello);
            send().await.unwrap();
            assert_eq!(
                read_record(&mut relay).await.unwrap(),
                Record::Packet {
                    remote: Some(endpoint),
                    packet: "outbound physical packet".into()
                }
            );
            *network.relay.lock().unwrap() = Some(relay);
        }
        let v6 = "[2001:470::1]:1".parse().unwrap();
        network.inject(tr.local_addresses()[1], Ok((v6, vec![7; 17])));
        assert_eq!(events.recv().await.unwrap(), (1, v6, vec![7; 17]));
        network.resume.notify_one();
        tick(0).await;
        let mut relay = network.relay.lock().unwrap().take().unwrap();
        if delay {
            assert_eq!(read_record(&mut relay).await.unwrap(), Record::Hello);
        }
        assert_eq!(
            read_record(&mut relay).await.unwrap_err().to_string(),
            "EOF"
        );
        assert_eq!(send().await.unwrap_err().to_string(), "direct failed");
        let logs = network.logs.lock().unwrap().clone();
        if delay {
            assert!(logs.is_empty());
        } else {
            assert_eq!(
                logs,
                [
                    "TCP fallback relay connection established to 127.0.0.1:5000",
                    "direct UDP recovered; TCP fallback closed"
                ]
            );
        }
        tr.close().unwrap();
        tr.wait().await;
    }
}

#[tokio::test(start_paused = true)]
async fn close_cancels_initial_binds_and_per_peer_dials() {
    for shared in [true, false] {
        let network = Arc::new(Network::default());
        network.delay_udp.store(true, Relaxed);
        let tr = Transport::new(Config {
            shared_udp: shared,
            ..network.config()
        })
        .unwrap();
        let pending = tr.clone();
        let task = tokio::spawn(async move {
            pending.start(receiver().0).await?;
            pending
                .send(-1, "10.1.1.1:9993".parse().unwrap(), &[7])
                .await
        });
        network.blocked.notified().await;
        tr.close().unwrap();
        assert_eq!(
            task.await.unwrap().unwrap_err().to_string(),
            "ZeroTier physical transport is closed"
        );
        tr.wait().await;
        assert!(
            network
                .inputs
                .lock()
                .unwrap()
                .values()
                .all(|input| input.is_closed())
        );
        assert!(tr.local_addresses().is_empty());
    }
}
