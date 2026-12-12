//! Datagram routing and lifetime management for accepted UDP sessions.

use std::collections::HashMap;
use std::future::{Future, pending};
use std::io;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use mahoro_common::buffer_pool::PooledBuffer;
use mahoro_common::metadata::Metadata;
use mahoro_dns::resolver::DnsResolver;
use mahoro_outbound::adapter::{
    DatagramSocket, DirectIpPreference, resolve_direct_udp_target, resolve_udp_target,
};
use mahoro_transport::socks5::SocksAddr;
use tokio::sync::{Notify, mpsc};
use tokio::time::{Instant, sleep};

use crate::dial_retry::DialRetry;
use crate::stats::{ConnectionTracker, NewTrackerParams};
use crate::tunnel::Tunnel;

const IDLE_TIMEOUT: Duration = Duration::from_secs(60);

async fn receive_until_idle(
    receive: impl Future<Output = io::Result<(usize, SocketAddr)>>,
    activity: &Notify,
) -> Option<io::Result<(usize, SocketAddr)>> {
    let idle = sleep(IDLE_TIMEOUT);
    tokio::pin!(receive, idle);
    loop {
        // An adapter may have already read a datagram into an in-flight response.
        // Renew its deadline without dropping the receive.
        tokio::select! {
            packet = &mut receive => return Some(packet),
            () = activity.notified() => idle.as_mut().reset(Instant::now() + IDLE_TIMEOUT),
            () = &mut idle => return None,
        }
    }
}

/// Number of datagrams an inbound UDP session queues while establishing its outbound.
pub const UDP_QUEUE_CAPACITY: usize = 128;

pub struct UdpPacket<R> {
    pub target: SocksAddr,
    pub payload: Vec<u8>,
    pub reply: R,
    pub resolver: Arc<DnsResolver>,
}

/// Determines whether closing the ingress queue ends an active UDP route.
#[derive(Clone, Copy)]
pub enum UdpSessionLifetime {
    Ingress,
    IdleTimeout,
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

    async fn resolve_udp_packet(
        resolver: &DnsResolver,
        target: &SocksAddr,
        socket: &dyn DatagramSocket,
        direct_ip_preference: Option<DirectIpPreference>,
    ) -> io::Result<SocketAddr> {
        let metadata = match target {
            SocksAddr::Domain(host, port) => Metadata {
                host: host.clone(),
                dst_port: *port,
                ..Default::default()
            },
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
                metadata
            }
        };
        if let Some(resolved) = socket.resolve_target(&metadata) {
            return resolved.await;
        }
        if let Some(preference) = direct_ip_preference {
            resolve_direct_udp_target(resolver.direct().unwrap_or(resolver), &metadata, preference)
                .await
        } else {
            resolve_udp_target(resolver, &metadata).await
        }
    }

    /// Routes the first datagram and uses the selected outbound for the rest of the session.
    pub async fn handle_udp<R: Clone + Send, F: Future<Output = io::Result<()>> + Send>(
        &self,
        mut metadata: Metadata,
        first: UdpPacket<R>,
        packets: &mut mpsc::Receiver<UdpPacket<R>>,
        lifetime: UdpSessionLifetime,
        on_upload: fn(&R),
        write_back: impl Fn(R, SocketAddr, Vec<u8>) -> F + Send,
    ) -> io::Result<()> {
        if !self.accepts_udp_target(&first.target) {
            return Err(io::Error::other("invalid UDP destination"));
        }
        let buffered = self.sniff_udp(&mut metadata, &first.payload, packets).await;
        Self::apply_dns_mapping(self.resolver(), &mut metadata);
        let matched = self.match_inbound(&mut metadata).await?;
        let mut ctx = self.dial_context();
        ctx.resolver = first.resolver.clone();
        let dial_metadata = metadata.pure();
        let mut retry = DialRetry::new();
        let outbound = loop {
            if let Some(dial) = retry
                .attempt(
                    matched.adapter.dial_datagram(&dial_metadata, &ctx),
                    |error| {
                        self.log_dial_error(&matched, &metadata, error);
                    },
                )
                .await?
            {
                break dial;
            }
        };
        let destination = outbound.destination;
        let direct_ip_preference = outbound.direct_ip_preference;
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
            let mut buffered = std::iter::once(first).chain(buffered);
            loop {
                let Some(packet) = (match buffered.next() {
                    Some(packet) => Some(packet),
                    None => packets.recv().await,
                }) else {
                    break;
                };
                // A reused session sends replies through the last processed ingress.
                *reply.lock().expect("UDP reply target") = packet.reply.clone();
                let addr = match destinations.get(&packet.target).copied() {
                    Some(addr) => Some(addr),
                    None => Self::resolve_udp_packet(
                        &packet.resolver,
                        &packet.target,
                        socket.as_ref(),
                        direct_ip_preference,
                    )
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
                        on_upload(&packet.reply);
                        tracker.0.record_upload(size as i64);
                        activity.notify_one();
                    }
                }
            }
            if matches!(lifetime, UdpSessionLifetime::IdleTimeout) {
                pending::<()>().await;
            }
            Ok(())
        };
        let download = async {
            let mut buffer = PooledBuffer::new(u16::MAX as usize);
            loop {
                let Some(packet) =
                    receive_until_idle(socket.recv_from(&mut buffer), &activity).await
                else {
                    return Ok(());
                };
                let (size, from) = packet?;
                let source = restored_ips
                    .lock()
                    .expect("UDP destination map")
                    .get(&from.ip())
                    .map_or(from, |ip| SocketAddr::new(*ip, from.port()));
                tracker.0.record_download(size as i64);
                let reply = reply.lock().expect("UDP reply target").clone();
                write_back(reply, source, buffer[..size].to_vec()).await?;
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

#[cfg(test)]
mod tests {
    use std::future::poll_fn;
    use std::task::Poll;

    use tokio::sync::oneshot;

    use super::*;

    #[tokio::test]
    async fn upload_renews_a_pending_datagram_read() {
        let activity = Notify::new();
        let (send, response) = oneshot::channel();
        let packet = (7, SocketAddr::from(([127, 0, 0, 1], 53)));
        let receive = async { response.await.map_err(io::Error::other) };
        let mut read = std::pin::pin!(receive_until_idle(receive, &activity));

        poll_fn(|cx| {
            assert!(read.as_mut().poll(cx).is_pending());
            activity.notify_one();
            assert!(read.as_mut().poll(cx).is_pending());
            Poll::Ready(())
        })
        .await;

        // An actor can complete its original receive after the upload has renewed the idle timer.
        send.send(packet).unwrap();
        assert_eq!(read.await.unwrap().unwrap(), packet);
    }
}
