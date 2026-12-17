// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

use std::io;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU16, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use super::receiver;
use async_trait::async_trait;
use mahoro_zerotier_transport::{
    Config, Datagram, Dialer, Interface, Stream, TcpFallbackMode, Transport,
};
use serde_json::{Value, json};

struct Socket {
    local: SocketAddr,
    name: String,
    buffers: [AtomicUsize; 2],
    writes: Arc<Mutex<Vec<String>>>,
}

#[async_trait]
impl Datagram for Socket {
    fn local_addr(&self) -> io::Result<SocketAddr> {
        Ok(self.local)
    }
    async fn recv_from(&self, _: &mut [u8]) -> io::Result<(usize, SocketAddr)> {
        std::future::pending().await
    }
    async fn send_to(&self, data: &[u8], _: SocketAddr) -> io::Result<usize> {
        for value in &self.buffers {
            assert_eq!(value.load(Ordering::Relaxed), 1 << 20);
        }
        self.writes.lock().unwrap().push(self.name.clone());
        if data[0] == 1 || data[0] == 2 && self.local.port() == 22001 {
            return Err(io::Error::other("send failure"));
        }
        Ok(data.len() - usize::from(data[0] == 3))
    }
    fn set_read_buffer(&self, len: usize) -> io::Result<()> {
        self.buffers[0].store(len, Ordering::Relaxed);
        Err(io::Error::other("read buffer"))
    }
    fn set_write_buffer(&self, len: usize) -> io::Result<()> {
        self.buffers[1].store(len, Ordering::Relaxed);
        Ok(())
    }
}

struct Sockets {
    scenario: String,
    connected: AtomicUsize,
    next: AtomicU16,
    writes: Arc<Mutex<Vec<String>>>,
}

#[async_trait]
impl Dialer for Sockets {
    async fn listen_packet(&self, mut addr: SocketAddr) -> io::Result<Arc<dyn Datagram>> {
        if matches!(self.scenario.as_str(), "unavailable" | "required")
            || self.scenario == "v4" && addr.is_ipv6()
        {
            return Err(io::Error::other(if addr.is_ipv4() {
                "bind udp4"
            } else {
                "bind udp6"
            }));
        }
        if addr.port() == 0 {
            addr.set_port(self.next.fetch_add(1, Ordering::Relaxed));
        }
        if self.scenario == "specific" && addr.is_ipv4() {
            addr.set_ip("10.33.0.3".parse().unwrap());
        }
        Ok(Arc::new(Socket {
            local: addr,
            name: addr.to_string(),
            buffers: Default::default(),
            writes: self.writes.clone(),
        }))
    }
    async fn connect_udp(&self, remote: SocketAddr) -> io::Result<Arc<dyn Datagram>> {
        let index = self.connected.fetch_add(1, Ordering::Relaxed);
        Ok(Arc::new(Socket {
            local: "127.0.0.1:2022".parse().unwrap(),
            name: format!("connected {remote} #{index}"),
            buffers: Default::default(),
            writes: self.writes.clone(),
        }))
    }
    async fn dial_tcp(&self, _: &str) -> io::Result<Box<dyn Stream>> {
        panic!("unexpected dial")
    }
}

fn interfaces() -> io::Result<Vec<Interface>> {
    Ok(["lan0", "wan0", "loop", "down"]
        .into_iter()
        .enumerate()
        .map(|(i, name)| Interface {
            name: name.to_string(),
            up: name != "down",
            loopback: name == "loop",
            addresses: vec![
                format!("10.4.{i}.1").parse().unwrap(),
                format!("fd00:{}::1", i + 1).parse().unwrap(),
            ],
        })
        .collect())
}

fn reason<T>(result: io::Result<T>) -> String {
    result.err().map(|e| e.to_string()).unwrap_or_default()
}

fn sorted(addresses: Vec<SocketAddr>) -> Vec<String> {
    let mut result: Vec<_> = addresses.into_iter().map(|a| a.to_string()).collect();
    result.sort();
    result
}

#[tokio::test]
async fn socket_lifecycle_and_selection_match_go() {
    let mut rows = include_str!("../transport.jsonl")
        .lines()
        .map(|line| serde_json::from_str::<Value>(line).unwrap());
    while let Some(start) = rows.next() {
        let scenario = start[1].as_str().unwrap();
        let writes = Arc::new(Mutex::new(Vec::new()));
        let dialer = Sockets {
            scenario: scenario.to_owned(),
            connected: AtomicUsize::new(1),
            next: AtomicU16::new(22001),
            writes: writes.clone(),
        };
        let mut config = Config {
            dialer: Some(Arc::new(dialer)),
            shared_udp: scenario != "connected",
            require_shared_udp: matches!(scenario, "required" | "v4"),
            interfaces: Some(Arc::new(interfaces)),
            tcp_fallback_mode: TcpFallbackMode::Disabled,
            ..Default::default()
        };
        match scenario {
            "primary" => {
                config.primary_port = 9993;
                config.secondary_port = -1;
            }
            "specific" => config.interface_name = "wan0".to_owned(),
            "forced" => config.tcp_fallback_mode = TcpFallbackMode::Force,
            _ => {}
        }
        let tr = Transport::new(config).unwrap();
        let (node, _) = receiver();
        let remote = "10.2.3.4:9993".parse().unwrap();
        let before = reason(tr.send(-1, remote, &[0, 1, 2, 3]).await);
        let first = reason(tr.start(node.clone()).await);
        let second = reason(tr.start(node.clone()).await);
        assert_eq!(
            start,
            json!([
                "start",
                scenario,
                before,
                first,
                second,
                sorted(tr.local_addresses()),
                sorted(tr.direct_paths())
            ])
        );
        loop {
            let expected = rows.next().unwrap();
            if expected[0] == "close" {
                tr.close().unwrap();
                tr.wait().await;
                let start = reason(tr.start(node.clone()).await);
                let send = reason(tr.send(0, remote, &[0, 1, 2, 3]).await);
                assert_eq!(
                    expected,
                    json!([
                        "close",
                        start,
                        send,
                        reason(tr.close()),
                        sorted(tr.local_addresses()),
                        sorted(tr.direct_paths())
                    ])
                );
                break;
            }
            let id = expected[1].as_i64().unwrap();
            let destination = expected[2].as_str().unwrap().parse().unwrap();
            let mode = expected[3].as_u64().unwrap() as u8;
            let result = reason(tr.send(id, destination, &[mode, 1, 2, 3]).await);
            let mut sent = std::mem::take(&mut *writes.lock().unwrap());
            sent.sort();
            assert_eq!(
                expected,
                json!(["send", id, destination.to_string(), mode, sent, result]),
                "{scenario}"
            );
        }
    }
}
