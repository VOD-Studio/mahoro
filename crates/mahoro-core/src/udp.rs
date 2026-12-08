//! Datagram routing and lifetime management for accepted UDP sessions.

use std::collections::HashMap;
use std::future::Future;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use mahoro_common::metadata::Metadata;
use mahoro_dns::resolver::DnsResolver;
use mahoro_net::dialer::DEFAULT_TCP_TIMEOUT;
use mahoro_outbound::adapter::ProxyType;
use mahoro_transport::socks5::SocksAddr;
use tokio::sync::{Notify, mpsc};
use tokio::time::timeout;

use crate::stats::{ConnectionTracker, NewTrackerParams};
use crate::tunnel::Tunnel;

const IDLE_TIMEOUT: Duration = Duration::from_secs(60);

pub struct UdpPacket<R> {
    pub target: SocksAddr,
    pub payload: Vec<u8>,
    pub reply: R,
    pub resolver: Arc<DnsResolver>,
}

// Dropping the relay must also unregister its tracker.
struct UdpTracker(Arc<ConnectionTracker>);

impl Drop for UdpTracker {
    fn drop(&mut self) {
        self.0.close();
    }
}

impl Tunnel {
    /// Checks that an ingress datagram has a destination and any required FakeIP lease.
    #[must_use]
    pub fn accepts_udp_target(&self, target: &SocksAddr) -> bool {
        target.port() != 0
            && target.to_socket_addr().is_none_or(|address| {
                !self
                    .resolver()
                    .is_unleased_fakeip(address.ip().to_canonical())
            })
    }

    async fn udp_destination(
        resolver: &DnsResolver,
        host: &str,
        ip: Option<IpAddr>,
        port: u16,
    ) -> io::Result<SocketAddr> {
        let ip = if let Some(ip) = ip {
            ip
        } else {
            resolver
                .resolve_real_ip(host)
                .await
                .map_err(io::Error::other)?
                .ips
                .into_iter()
                .next()
                .ok_or_else(|| io::Error::other("UDP destination did not resolve"))?
        };
        Ok(SocketAddr::new(ip.to_canonical(), port))
    }

    async fn resolve_udp_packet(
        resolver: &DnsResolver,
        target: &SocksAddr,
    ) -> io::Result<SocketAddr> {
        match target {
            SocksAddr::Domain(host, port) => {
                Self::udp_destination(resolver, host, None, *port).await
            }
            _ => {
                let addr = target.to_socket_addr().expect("IP target");
                let ip = addr.ip().to_canonical();
                if resolver.is_unleased_fakeip(ip) {
                    return Err(io::Error::other("missing UDP FakeIP mapping"));
                }
                let mut metadata = Metadata {
                    dst_ip: Some(ip),
                    dst_port: addr.port(),
                    ..Default::default()
                };
                Self::apply_dns_mapping(resolver, &mut metadata);
                Self::udp_destination(resolver, &metadata.host, metadata.dst_ip, metadata.dst_port)
                    .await
            }
        }
    }

    /// Routes the first datagram and uses the selected outbound for the rest of the session.
    pub async fn handle_udp<R: Clone + Send, F: Future<Output = io::Result<()>> + Send>(
        &self,
        mut metadata: Metadata,
        first: UdpPacket<R>,
        mut packets: mpsc::Receiver<UdpPacket<R>>,
        write_back: impl Fn(R, SocketAddr, Vec<u8>) -> F + Send,
    ) -> io::Result<()> {
        if !self.accepts_udp_target(&first.target) {
            return Err(io::Error::other("invalid UDP destination"));
        }
        let matched = self.match_proxy(&mut metadata).await;
        if matches!(
            matched.adapter.proxy_type(),
            ProxyType::Reject | ProxyType::RejectDrop
        ) {
            return Ok(());
        }
        let ctx = self.dial_context();
        let (destination, outbound) = timeout(DEFAULT_TCP_TIMEOUT, async {
            let destination = Self::udp_destination(
                &first.resolver,
                &metadata.host,
                metadata.dst_ip,
                metadata.dst_port,
            )
            .await?;
            let outbound = matched
                .adapter
                .dial_datagram(&metadata.pure(), destination, &ctx)
                .await?;
            Ok::<_, io::Error>((destination, outbound))
        })
        .await??;
        metadata.remote_dst = outbound.remote_destination;
        let tracker = UdpTracker(self.stats().track(NewTrackerParams {
            metadata,
            chains: outbound.chain,
            provider_chains: outbound.provider_chain,
            rule: matched.rule_name,
            rule_payload: matched.rule_payload,
            initial_upload: 0,
            initial_download: 0,
            push_to_manager: true,
        }));
        let cancel = Arc::new(Notify::new());
        let close = cancel.clone();
        tracker.0.set_on_close(move || close.notify_one());
        if tracker.0.is_closed() {
            return Ok(());
        }

        let socket = outbound.socket;
        let restored_ips = Mutex::new(HashMap::new());
        let activity = Notify::new();
        let reply = Mutex::new(first.reply.clone());
        let upload = async {
            let mut destinations = HashMap::from([(first.target.clone(), destination)]);
            let mut next = Some(first);
            while let Some(packet) = next.take() {
                // A reused session sends replies through the last processed ingress.
                *reply.lock().expect("UDP reply target") = packet.reply;
                let addr = match destinations.get(&packet.target).copied() {
                    Some(addr) => Some(addr),
                    None => Self::resolve_udp_packet(&packet.resolver, &packet.target)
                        .await
                        .ok(),
                };
                if let Some(addr) = addr {
                    destinations.insert(packet.target.clone(), addr);
                    if let Some(original) = packet.target.to_socket_addr() {
                        restored_ips
                            .lock()
                            .expect("UDP destination map")
                            .entry(addr.ip())
                            .or_insert(original.ip().to_canonical());
                    }
                    if let Ok(size) = socket.send_to(&packet.payload, addr).await {
                        tracker.0.record_upload(size as i64);
                        activity.notify_one();
                    }
                }
                next = packets.recv().await;
            }
            Ok(())
        };
        let download = async {
            let mut buffer = vec![0; u16::MAX as usize];
            loop {
                let received = timeout(IDLE_TIMEOUT, async {
                    tokio::select! {
                        packet = socket.recv_from(&mut buffer) => Some(packet),
                        () = activity.notified() => None,
                    }
                })
                .await;
                let (size, from) = match received {
                    Ok(Some(packet)) => packet?,
                    Ok(None) => continue,
                    Err(_) => return Ok(()),
                };
                let source_ip = restored_ips
                    .lock()
                    .expect("UDP destination map")
                    .get(&from.ip())
                    .copied()
                    .unwrap_or(from.ip());
                tracker.0.record_download(size as i64);
                let reply = reply.lock().expect("UDP reply target").clone();
                write_back(
                    reply,
                    SocketAddr::new(source_ip, from.port()),
                    buffer[..size].to_vec(),
                )
                .await?;
            }
        };
        tokio::select! {
            biased;
            () = cancel.notified() => Ok(()),
            result = download => result,
            result = upload => result,
        }
    }
}
