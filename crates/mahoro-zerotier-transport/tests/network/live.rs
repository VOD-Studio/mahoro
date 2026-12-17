// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

use std::io;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use async_trait::async_trait;
use mahoro_zerotier_transport::tcpfallback::{
    Record, encode_packet, hello_record, read_record, write_record,
};
use mahoro_zerotier_transport::{
    ANY_LOCAL_SOCKET, Config, NetDialer, Node, TcpFallbackMode, Transport,
};
use tokio::net::{TcpListener, UdpSocket};
use tokio::sync::Notify;
use tokio::time::timeout;

use super::receiver;

const LIMIT: Duration = Duration::from_secs(3);

fn direct(shared: bool) -> Transport {
    Transport::new(Config {
        dialer: Some(Arc::new(NetDialer)),
        shared_udp: shared,
        require_shared_udp: shared,
        tcp_fallback_mode: TcpFallbackMode::Disabled,
        ..Default::default()
    })
    .unwrap()
}

#[tokio::test]
async fn udp_returns_stable_handles_and_closes_every_binding() {
    timeout(LIMIT, async {
        for shared in [true, false] {
            let tr = direct(shared);
            let (node, mut rx) = receiver();
            tr.start(node).await.unwrap();
            let bound = tr.local_addresses();
            assert_eq!(bound.len(), if shared { 4 } else { 0 });
            if shared {
                assert_eq!(bound[0].port(), bound[1].port());
                assert_eq!(bound[2].port(), bound[3].port());
                assert_ne!(bound[0].port(), bound[2].port());
            }
            for (index, listen) in ["127.0.0.1:0", "[::1]:0"].into_iter().enumerate() {
                let peer = UdpSocket::bind(listen).await.unwrap();
                let remote = peer.local_addr().unwrap();
                tr.send(ANY_LOCAL_SOCKET, remote, b"out").await.unwrap();
                let mut ids = Vec::new();
                let mut buf = [0; 8];
                for _ in 0..if shared { 2 } else { 1 } {
                    let (n, source) = peer.recv_from(&mut buf).await.unwrap();
                    assert_eq!(&buf[..n], b"out");
                    peer.send_to(b"in", source).await.unwrap();
                    let (id, address, data) = rx.recv().await.unwrap();
                    assert_eq!((address, data), (remote, b"in".to_vec()));
                    ids.push((id, source));
                    if shared {
                        assert_eq!(bound[id as usize].port(), source.port());
                    }
                }
                ids.sort();
                let handles: Vec<_> = ids.iter().map(|&(id, _)| id).collect();
                assert_eq!(
                    handles,
                    if shared {
                        vec![index as i64, index as i64 + 2]
                    } else {
                        vec![ANY_LOCAL_SOCKET]
                    }
                );
                let (id, source) = ids[0];
                tr.send(id, remote, b"again").await.unwrap();
                assert_eq!(peer.recv_from(&mut buf).await.unwrap(), (5, source));
                assert_eq!(&buf[..5], b"again");
            }
            tr.close().unwrap();
            tr.wait().await;
            for addr in bound {
                drop(UdpSocket::bind(addr).await.unwrap());
            }
        }
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn forced_fallback_uses_a_private_relay_with_no_udp_binds() {
    timeout(LIMIT, async {
        let relay = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let tr = Transport::new(Config {
            dialer: Some(Arc::new(NetDialer)),
            shared_udp: true,
            tcp_fallback_mode: TcpFallbackMode::Force,
            tcp_fallback_relay: relay.local_addr().unwrap().to_string(),
            ..Default::default()
        })
        .unwrap();
        let (node, mut rx) = receiver();
        tr.start(node).await.unwrap();
        assert!(tr.local_addresses().is_empty());
        // This global address is only a field in a record exchanged on loopback.
        let endpoint = "8.1.2.3:9993".parse().unwrap();
        let payload = b"full physical payload";
        assert_eq!(
            tr.send(0, endpoint, payload).await.unwrap_err().to_string(),
            "ZeroTier TCP fallback is not connected"
        );
        let (mut stream, source) = relay.accept().await.unwrap();
        assert!(source.ip().is_loopback());
        assert_eq!(read_record(&mut stream).await.unwrap(), Record::Hello);
        write_record(&mut stream, &hello_record()).await.unwrap();
        write_record(&mut stream, &encode_packet(endpoint, payload).unwrap())
            .await
            .unwrap();
        assert_eq!(
            rx.recv().await.unwrap(),
            (ANY_LOCAL_SOCKET, endpoint, payload.to_vec())
        );
        tr.send(0, endpoint, payload).await.unwrap();
        assert_eq!(
            read_record(&mut stream).await.unwrap(),
            Record::Packet {
                remote: Some(endpoint),
                packet: payload.as_slice().into()
            }
        );
        tr.close().unwrap();
        tr.wait().await;
        assert_eq!(
            read_record(&mut stream).await.unwrap_err().to_string(),
            "EOF"
        );
    })
    .await
    .unwrap();
}

struct ClosingNode {
    transport: Transport,
    closing: Notify,
    finish: Notify,
}
#[async_trait]
impl Node for ClosingNode {
    fn online(&self) -> bool {
        true
    }
    async fn process_wire_packet(
        &self,
        _: i64,
        _: SocketAddr,
        _: &[u8],
        _: Instant,
    ) -> io::Result<()> {
        self.transport.close()?;
        self.closing.notify_one();
        self.finish.notified().await;
        Ok(())
    }
}

#[tokio::test]
async fn closing_from_a_callback_does_not_wait_for_itself() {
    timeout(LIMIT, async {
        let tr = direct(true);
        let node = Arc::new(ClosingNode {
            transport: tr.clone(),
            closing: Notify::new(),
            finish: Notify::new(),
        });
        tr.start(node.clone()).await.unwrap();
        let port = tr.local_addresses()[0].port();
        UdpSocket::bind("127.0.0.1:0")
            .await
            .unwrap()
            .send_to(b"x", ("127.0.0.1", port))
            .await
            .unwrap();
        node.closing.notified().await;
        assert!(tr.local_addresses().is_empty());
        assert!(timeout(Duration::from_millis(10), tr.wait()).await.is_err());
        node.finish.notify_one();
        tr.wait().await;
    })
    .await
    .unwrap();
}
