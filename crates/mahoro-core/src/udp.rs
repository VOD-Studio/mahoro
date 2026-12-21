//! Datagram routing and lifetime management for accepted UDP sessions.

use std::collections::HashMap;
use std::future::{Future, pending};
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use mahoro_common::buffer_pool::PooledBuffer;
use mahoro_common::conn_trace::{FlowMetadataInit, FlowStatus, FlowTraceGuard, TraceStage};
use mahoro_common::metadata::Metadata;
use mahoro_dns::resolver::{DnsResolver, QueryInitiator, with_query_initiator};
use mahoro_outbound::adapter::{
    DatagramSocket, DirectIpPreference, resolve_direct_udp_target, resolve_udp_target,
};
pub use mahoro_transport::socks5::SocksAddr;
use tokio::sync::{Notify, mpsc};
use tokio::time::{Instant, sleep};

use crate::dial_retry::DialRetry;
use crate::stats::{ConnectionTracker, NewTrackerParams};
use crate::tunnel::Tunnel;

const IDLE_TIMEOUT: Duration = Duration::from_secs(60);

async fn receive_until_idle<T>(receive: impl Future<Output = T>, activity: &Notify) -> Option<T> {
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

/// The pinned packet sender remembers the first valid IP for each original
/// destination across the whole association. The port belongs to each packet.
#[derive(Default)]
struct UdpDestinations {
    hosts: HashMap<String, IpAddr>,
    addresses: HashMap<IpAddr, IpAddr>,
    originals: HashMap<IpAddr, IpAddr>,
}

impl UdpDestinations {
    fn remember(&mut self, original: &SocksAddr, destination: SocketAddr) {
        let destination = destination.ip().to_canonical();
        match original {
            SocksAddr::Domain(host, _) => {
                self.hosts.entry(host.clone()).or_insert(destination);
            }
            _ => {
                let origin = original
                    .to_socket_addr()
                    .expect("IP target")
                    .ip()
                    .to_canonical();
                self.addresses.entry(origin).or_insert(destination);
                self.originals.entry(destination).or_insert(origin);
            }
        }
    }

    fn destination(&self, target: &SocksAddr) -> Option<SocketAddr> {
        let ip = match target {
            SocksAddr::Domain(host, _) => self.hosts.get(host),
            _ => self
                .addresses
                .get(&target.to_socket_addr()?.ip().to_canonical()),
        }?;
        Some(SocketAddr::new(*ip, target.port()))
    }

    fn restore(&self, source: SocketAddr) -> SocketAddr {
        let ip = source.ip().to_canonical();
        SocketAddr::new(
            self.originals.get(&ip).copied().unwrap_or(ip),
            source.port(),
        )
    }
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
            with_query_initiator(
                QueryInitiator::Direct,
                resolve_direct_udp_target(
                    resolver.direct().unwrap_or(resolver),
                    &metadata,
                    preference,
                ),
            )
            .await
        } else {
            resolve_udp_target(resolver, &metadata).await
        }
    }

    /// Routes the first datagram and uses the selected outbound for the rest of the session.
    pub async fn handle_udp<R: Clone + Send, F: Future<Output = io::Result<()>> + Send>(
        &self,
        metadata: Metadata,
        first: UdpPacket<R>,
        packets: &mut mpsc::Receiver<UdpPacket<R>>,
        lifetime: UdpSessionLifetime,
        on_upload: fn(&R),
        write_back: impl Fn(R, SocketAddr, Vec<u8>) -> F + Send,
    ) -> io::Result<()> {
        self.forward_inbound(
            metadata.inbound_type,
            self.relay_udp(metadata, first, packets, lifetime, on_upload, write_back),
        )
        .await
    }

    async fn relay_udp<R: Clone + Send, F: Future<Output = io::Result<()>> + Send>(
        &self,
        metadata: Metadata,
        first: UdpPacket<R>,
        packets: &mut mpsc::Receiver<UdpPacket<R>>,
        lifetime: UdpSessionLifetime,
        on_upload: fn(&R),
        write_back: impl Fn(R, SocketAddr, Vec<u8>) -> F + Send,
    ) -> io::Result<()> {
        if self.stats().traces().is_enabled() {
            let trace_id = uuid::Uuid::new_v4();
            if let Some(guard) = self.stats().traces().begin_flow(|| FlowMetadataInit {
                id: trace_id.to_string(),
                network: metadata.network.as_str().to_owned(),
                inbound_type: metadata.inbound_type.as_str().to_owned(),
                inbound_name: metadata.in_name.clone(),
                source: metadata
                    .src_ip
                    .map(|ip| SocketAddr::new(ip, metadata.src_port)),
                host: metadata.host.clone(),
                dst_ip: metadata.dst_ip,
                dst_port: metadata.dst_port,
            }) {
                let flow = guard.trace();
                return mahoro_common::conn_trace::scope(
                    flow,
                    self.relay_udp_traced(
                        metadata,
                        first,
                        packets,
                        lifetime,
                        on_upload,
                        write_back,
                        Some(trace_id),
                        Some(guard),
                    ),
                )
                .await;
            }
        }
        self.relay_udp_traced(
            metadata, first, packets, lifetime, on_upload, write_back, None, None,
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    async fn relay_udp_traced<R: Clone + Send, F: Future<Output = io::Result<()>> + Send>(
        &self,
        mut metadata: Metadata,
        first: UdpPacket<R>,
        packets: &mut mpsc::Receiver<UdpPacket<R>>,
        lifetime: UdpSessionLifetime,
        on_upload: fn(&R),
        write_back: impl Fn(R, SocketAddr, Vec<u8>) -> F + Send,
        trace_id: Option<uuid::Uuid>,
        trace_guard: Option<FlowTraceGuard>,
    ) -> io::Result<()> {
        if !self.accepts_udp_target(&first.target) {
            if let Some(guard) = trace_guard {
                guard.finish(
                    FlowStatus::Failed,
                    "invalid_destination",
                    Some("invalid UDP destination"),
                    0,
                    0,
                );
            }
            return Err(io::Error::other("invalid UDP destination"));
        }
        let buffered = self.sniff_udp(&mut metadata, &first.payload, packets).await;
        Self::apply_dns_mapping(self.resolver(), &mut metadata);
        #[cfg(feature = "mitm")]
        if let Some(runtime) = self.mitm_runtime()
            && should_downgrade_quic(&runtime, &metadata, &first.payload, &buffered)
        {
            if let Some(guard) = trace_guard {
                guard.record(TraceStage::MitmIntercept {
                    mode: "quic_downgrade",
                    alpn: None,
                    handshake_ok: None,
                    pinning_alert: None,
                    error: None,
                });
                guard.finish(FlowStatus::Rejected, "quic_downgrade", None, 0, 0);
            }
            return Ok(());
        }
        let matched = match self.match_inbound(&mut metadata).await {
            Ok(matched) => matched,
            Err(error) => {
                if let Some(guard) = trace_guard {
                    guard.finish(
                        FlowStatus::Failed,
                        "route_failed",
                        Some(&error.to_string()),
                        0,
                        0,
                    );
                }
                return Err(error);
            }
        };
        let mut ctx = self.dial_context();
        ctx.resolver = first.resolver.clone();
        let dial_metadata = metadata.pure();
        let mut retry = DialRetry::new();
        let mut attempt_num = 0u32;
        let outbound = loop {
            attempt_num = attempt_num.saturating_add(1);
            let attempt_start = trace_guard.is_some().then(std::time::Instant::now);
            let result = retry
                .attempt(
                    matched.adapter.dial_datagram(&dial_metadata, &ctx),
                    |error| {
                        self.log_dial_error(&matched, &metadata, error);
                        if let (Some(guard), Some(start)) = (trace_guard.as_ref(), attempt_start) {
                            let outcome = if error.kind() == io::ErrorKind::TimedOut {
                                "timeout"
                            } else {
                                "error"
                            };
                            guard.record(TraceStage::DialAttempt {
                                attempt: attempt_num,
                                adapter: matched.adapter.name().to_owned(),
                                network: "udp",
                                outcome,
                                duration_us: start.elapsed().as_micros() as u64,
                                chain: Vec::new(),
                                remote_dst: None,
                                error: Some(error.to_string()),
                            });
                        }
                    },
                )
                .await;
            #[cfg(feature = "embed")]
            if let Err(error) = &result
                && self.allows_inbound(metadata.inbound_type)
            {
                self.stats().notify_dial_failure(&matched, &metadata, error);
            }
            match result {
                Ok(Some(dial)) => {
                    if let (Some(guard), Some(start)) = (trace_guard.as_ref(), attempt_start) {
                        guard.record(TraceStage::DialAttempt {
                            attempt: attempt_num,
                            adapter: matched.adapter.name().to_owned(),
                            network: "udp",
                            outcome: "ok",
                            duration_us: start.elapsed().as_micros() as u64,
                            chain: dial.chain.clone(),
                            remote_dst: (!dial.remote_destination.is_empty())
                                .then(|| dial.remote_destination.clone()),
                            error: None,
                        });
                    }
                    break dial;
                }
                Ok(None) => {}
                Err(error) => {
                    if let Some(guard) = trace_guard {
                        guard.finish(
                            FlowStatus::Failed,
                            "dial_failed",
                            Some(&error.to_string()),
                            0,
                            0,
                        );
                    }
                    return Err(error);
                }
            }
        };
        let destination = outbound.destination;
        let direct_ip_preference = outbound.direct_ip_preference;
        metadata.remote_dst = outbound.remote_destination;
        if let Some(guard) = trace_guard.as_ref() {
            guard.mark_tracker_attached(&outbound.chain);
        }
        let tracker_params = NewTrackerParams {
            metadata,
            chains: outbound.chain,
            provider_chains: outbound.provider_chain,
            rule: matched.rule_name,
            rule_payload: matched.rule_payload,
            initial_upload: 0,
            initial_download: 0,
            push_to_manager: true,
        };
        let tracker = UdpTracker(match trace_id {
            Some(id) => self.stats().track_with_id(id, tracker_params),
            None => self.stats().track(tracker_params),
        });
        let cancel = Arc::new(Notify::new());
        let close = cancel.clone();
        tracker.0.set_on_close(move || close.notify_one());
        if tracker.0.is_closed() {
            if let Some(guard) = trace_guard {
                guard.finish(FlowStatus::Closed, "api_close", None, 0, 0);
            }
            return Ok(());
        }

        let socket = outbound.socket;
        let mut mappings = UdpDestinations::default();
        mappings.remember(&first.target, destination);
        let destinations = Mutex::new(mappings);
        let activity = Notify::new();
        let reply = Mutex::new(first.reply.clone());
        let trace_ref = trace_guard.as_ref().map(FlowTraceGuard::trace);
        let upload = async {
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
                let cached = destinations
                    .lock()
                    .expect("UDP destination map")
                    .destination(&packet.target);
                let addr = if let Some(cached) = cached {
                    cached
                } else {
                    let Ok(addr) = Self::resolve_udp_packet(
                        &packet.resolver,
                        &packet.target,
                        socket.as_ref(),
                        direct_ip_preference,
                    )
                    .await
                    else {
                        continue;
                    };
                    destinations
                        .lock()
                        .expect("UDP destination map")
                        .remember(&packet.target, addr);
                    addr
                };
                if let Ok(size) = socket.send_to(&packet.payload, addr).await {
                    on_upload(&packet.reply);
                    tracker.0.record_upload(size as i64);
                    activity.notify_one();
                }
            }
            if matches!(lifetime, UdpSessionLifetime::IdleTimeout) {
                pending::<()>().await;
            }
            Ok::<_, io::Error>(())
        };
        let idle_expired = std::sync::atomic::AtomicBool::new(false);
        let download = async {
            let mut buffer = None;
            let mut first_reply_recorded = trace_ref.is_none();
            loop {
                let receive = async {
                    if let Some(read) = socket.recv_owned() {
                        return read.await;
                    }
                    let buffer =
                        buffer.get_or_insert_with(|| PooledBuffer::new(socket.recv_buffer_size()));
                    let (size, from) = socket.recv_from(buffer).await?;
                    Ok((buffer[..size].to_vec(), from))
                };
                let Some(packet) = receive_until_idle(receive, &activity).await else {
                    idle_expired.store(true, std::sync::atomic::Ordering::Release);
                    return Ok(());
                };
                let (payload, from) = packet?;
                let source = destinations
                    .lock()
                    .expect("UDP destination map")
                    .restore(from);
                tracker.0.record_download(payload.len() as i64);
                if !first_reply_recorded
                    && !payload.is_empty()
                    && let Some(flow) = &trace_ref
                {
                    first_reply_recorded = true;
                    flow.record_stage(TraceStage::FirstReply {
                        bytes: payload.len(),
                    });
                }
                let reply = reply.lock().expect("UDP reply target").clone();
                write_back(reply, source, payload).await?;
            }
        };
        let result = tokio::select! {
            biased;
            () = cancel.notified() => Ok(()),
            result = download => result,
            result = upload => result,
        };
        if let Some(guard) = trace_guard {
            let (up, down) = tracker.0.transfer_totals();
            if tracker.0.is_closed() {
                guard.finish(FlowStatus::Closed, "api_close", None, up, down);
            } else if idle_expired.load(std::sync::atomic::Ordering::Acquire) {
                guard.finish(FlowStatus::Closed, "idle_timeout", None, up, down);
            } else {
                match &result {
                    Ok(()) => guard.finish(FlowStatus::Closed, "eof", None, up, down),
                    Err(error) => guard.finish(
                        FlowStatus::Failed,
                        "io_error",
                        Some(&error.to_string()),
                        up,
                        down,
                    ),
                }
            }
        }
        result
    }
}

#[cfg(feature = "mitm")]
fn should_downgrade_quic<R>(
    runtime: &crate::mitm::MitmRuntime,
    metadata: &Metadata,
    first: &[u8],
    buffered: &[UdpPacket<R>],
) -> bool {
    if metadata.skip_mitm || metadata.dst_port != 443 || !runtime.quic_downgrade || first.is_empty()
    {
        return false;
    }
    let mut sniffer = mahoro_net::sniffer::QuicSniffer::default();
    let mut result = sniffer.receive(first);
    for packet in buffered {
        if !matches!(result, Ok(None)) {
            break;
        }
        result = sniffer.receive(&packet.payload);
    }
    let sniffed_sni = match result {
        Ok(sni) => sni,
        Err(mahoro_net::sniffer::SniffError::HostIsIp) => None,
        Err(_) => return false,
    };
    let host = sniffed_sni
        .as_deref()
        .unwrap_or_else(|| metadata.rule_host());
    runtime.should_intercept(metadata.src_ip, host, metadata.dst_ip, 443)
}

#[cfg(test)]
mod tests {
    use std::future::poll_fn;
    use std::task::Poll;

    use tokio::sync::oneshot;

    use super::*;

    #[test]
    fn udp_mapping_preserves_each_port_and_the_first_reverse_lease() {
        let mut map = UdpDestinations::default();
        let resolved = SocketAddr::from(([127, 0, 0, 1], 4000));
        map.remember(&SocksAddr::parse_host_port("peer.test", 4000), resolved);
        map.remember(&SocksAddr::parse_host_port("198.18.0.12", 4001), resolved);
        map.remember(&SocksAddr::parse_host_port("198.18.0.13", 4002), resolved);
        for name in ["peer.test", "198.18.0.12", "::ffff:198.18.0.13"] {
            assert_eq!(
                map.destination(&SocksAddr::parse_host_port(name, 5000)),
                Some(SocketAddr::from(([127, 0, 0, 1], 5000)))
            );
        }
        assert_eq!(
            map.restore("[::ffff:127.0.0.1]:6000".parse().unwrap()),
            "198.18.0.12:6000".parse().unwrap()
        );
        assert_eq!(
            map.restore("[::ffff:127.0.0.2]:7000".parse().unwrap()),
            "127.0.0.2:7000".parse().unwrap()
        );
    }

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
