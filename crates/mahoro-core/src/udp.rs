//! Datagram routing and lifetime management for accepted UDP sessions.

use std::borrow::Cow;
use std::collections::{HashMap, HashSet};
use std::future::{Future, pending, poll_fn};
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::Poll;
use std::time::Duration;

use futures_util::TryFutureExt;
use mahoro_common::buffer_pool::PooledBuffer;
use mahoro_common::conn_trace::{FlowStatus, FlowTraceGuard, TraceStage};
use mahoro_common::metadata::Metadata;
use mahoro_common::notes;
use mahoro_dns::resolver::DnsResolver;
use mahoro_outbound::adapter::{DatagramSocket, TrackedDatagram, UdpResolution};
pub use mahoro_transport::socks5::SocksAddr;
use tokio::sync::{Notify, mpsc};
use tokio::time::{Instant, Sleep, sleep};

use crate::dial_retry::DialRetry;
use crate::stats::{ConnectionTracker, NewTrackerParams};
use crate::tunnel::{MatchOutcome, Tunnel};
use crate::udp_dispatch::PacketSource;

const IDLE_TIMEOUT: Duration = Duration::from_secs(60);

async fn receive_until_idle<T>(
    receive: impl Future<Output = T>,
    mut idle: Pin<&mut Sleep>,
    activity: &Mutex<Instant>,
) -> Option<T> {
    tokio::pin!(receive);
    loop {
        // Both halves run in this task. Only reschedule the timer when it
        // actually fires, without waking ourselves on each successful upload
        // or cancelling an adapter's in-flight receive.
        tokio::select! {
            packet = &mut receive => return Some(packet),
            () = &mut idle => {
                let deadline = *activity.lock().expect("UDP activity") + IDLE_TIMEOUT;
                if deadline <= Instant::now() {
                    return None;
                }
                idle.as_mut().reset(deadline);
            }
        }
    }
}

/// Give a blocked reply one full idle interval, independent of new uploads.
/// The caller can lend its receive timer: a successful write refreshes activity
/// and a failed write ends the relay. Ready writes never touch the timer.
/// Pin the write at the call site to avoid reserving a second copy of the
/// reply future for the entire lifetime of every UDP association.
pub fn write_reply<'a, T>(
    mut write: Pin<&'a mut impl Future<Output = io::Result<T>>>,
    mut timer: Pin<&'a mut Sleep>,
) -> impl Future<Output = io::Result<T>> + 'a {
    let mut armed = false;
    poll_fn(move |cx| {
        if let Poll::Ready(result) = write.as_mut().poll(cx) {
            if let Err(error) = &result {
                notes::udp(|udp| match error.kind() {
                    io::ErrorKind::TimedOut => udp.writeback_timeouts += 1,
                    _ => udp.writeback_errors += 1,
                });
            }
            return Poll::Ready(result);
        }
        if !armed {
            timer.as_mut().reset(Instant::now() + IDLE_TIMEOUT);
            armed = true;
        }
        timer.as_mut().poll(cx).map(|()| {
            notes::udp(|udp| udp.writeback_timeouts += 1);
            notes::finish("reply-timeout");
            Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "UDP reply write timed out",
            ))
        })
    })
}

/// A nonfatal drop keeps the association alive but did not enqueue a reply.
#[derive(Debug, PartialEq, Eq)]
pub enum UdpWriteBack {
    Accepted,
    QueueFull,
    IncompatibleFamily,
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
    // Domain keys never grow. IPv4-mapped addresses let both families share
    // a 16-byte slot without a discriminant; lookup restores the canonical IP.
    hosts: HashMap<Box<str>, Ipv6Addr>,
    first_ip: Option<(IpAddr, IpAddr)>,
    others: Option<Box<AdditionalIps>>,
}

// Most associations use just one IP. For fan-out, an untranslated address
// needs only a membership bit keyed by its native address, not two pairs.
#[derive(Default)]
struct AdditionalIps {
    direct_v4: HashSet<Ipv4Addr>,
    direct_v6: HashSet<Ipv6Addr>,
    translated: HashMap<IpAddr, IpAddr>,
    originals: HashMap<IpAddr, IpAddr>,
}

impl AdditionalIps {
    fn direct(&self, ip: IpAddr) -> bool {
        match ip {
            IpAddr::V4(v4) => self.direct_v4.contains(&v4),
            IpAddr::V6(v6) => self.direct_v6.contains(&v6),
        }
    }

    fn remember(
        &mut self,
        origin: IpAddr,
        destination: IpAddr,
        first_reverse: IpAddr,
    ) -> io::Result<()> {
        if origin == destination {
            match origin {
                IpAddr::V4(v4) => {
                    self.direct_v4.try_reserve(1).map_err(table_full)?;
                    self.direct_v4.insert(v4);
                }
                IpAddr::V6(v6) => {
                    self.direct_v6.try_reserve(1).map_err(table_full)?;
                    self.direct_v6.insert(v6);
                }
            }
        } else {
            self.translated.try_reserve(1).map_err(table_full)?;
            // A direct visit also pins the reverse address. Conversely a
            // later direct visit must not displace an earlier FakeIP lease.
            if destination != first_reverse
                && !self.direct(destination)
                && !self.originals.contains_key(&destination)
            {
                self.originals.try_reserve(1).map_err(table_full)?;
                self.originals.insert(destination, origin);
            }
            self.translated.insert(origin, destination);
        }
        Ok(())
    }
}

// Reserve before mutating either direction or forwarding the datagram.
// A failed table growth must retire the association, not abort the daemon.
fn table_full(_: std::collections::TryReserveError) -> io::Error {
    io::ErrorKind::OutOfMemory.into()
}

impl UdpDestinations {
    fn remember(&mut self, original: SocksAddr, destination: SocketAddr) -> io::Result<()> {
        let destination = destination.ip().to_canonical();
        match original {
            SocksAddr::Domain(host, _) => {
                self.hosts.try_reserve(1).map_err(table_full)?;
                let ip = match destination {
                    IpAddr::V4(v4) => v4.to_ipv6_mapped(),
                    IpAddr::V6(v6) => v6,
                };
                self.hosts.entry(host.into_boxed_str()).or_insert(ip);
            }
            _ => {
                let origin = original
                    .to_socket_addr()
                    .expect("IP target")
                    .ip()
                    .to_canonical();
                // The caller resolves only previously unseen targets.
                if let Some((_, reverse)) = self.first_ip {
                    self.others
                        .get_or_insert_default()
                        .remember(origin, destination, reverse)?;
                } else {
                    self.first_ip = Some((origin, destination));
                }
            }
        }
        Ok(())
    }

    fn destination(&self, target: &SocksAddr) -> Option<SocketAddr> {
        let ip = match target {
            SocksAddr::Domain(host, _) => self.hosts.get(host.as_str())?.to_canonical(),
            _ => {
                let ip = target.to_socket_addr()?.ip().to_canonical();
                let (first, destination) = self.first_ip?;
                if ip == first {
                    destination
                } else {
                    let others = self.others.as_ref()?;
                    if others.direct(ip) {
                        ip
                    } else {
                        *others.translated.get(&ip)?
                    }
                }
            }
        };
        Some(SocketAddr::new(ip, target.port()))
    }

    fn restore(&self, source: SocketAddr) -> SocketAddr {
        let ip = source.ip().to_canonical();
        let original = match self.first_ip {
            Some((origin, destination)) if ip == destination => origin,
            _ => self
                .others
                .as_ref()
                .and_then(|others| others.originals.get(&ip))
                .copied()
                .unwrap_or(ip),
        };
        SocketAddr::new(original, source.port())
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
        resolution: UdpResolution,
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
        resolution.resolve(resolver, &metadata).await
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
        self.handle_udp_borrowed(
            metadata,
            first,
            packets,
            lifetime,
            on_upload,
            move |reply, origin, payload| {
                write_back(reply, origin, payload.into_owned()).map_ok(|()| UdpWriteBack::Accepted)
            },
        )
        .await
    }

    /// Frame a reply directly from a socket's receive window. Only the
    /// returned future, not the borrowed packet, survives a pending write.
    pub fn handle_udp_borrowed<
        R: Clone + Send,
        F: Future<Output = io::Result<UdpWriteBack>> + Send,
    >(
        &self,
        mut metadata: Metadata,
        first: UdpPacket<R>,
        packets: &mut impl PacketSource<UdpPacket<R>>,
        lifetime: UdpSessionLifetime,
        on_upload: fn(&R),
        write_back: impl Fn(R, SocketAddr, Cow<'_, [u8]>) -> F + Send,
    ) -> impl Future<Output = io::Result<()>> + Send {
        let inbound = metadata.inbound_type;
        // Mutate the capture in place instead of retaining a second Metadata
        // in the async fn's argument slot for the entire association.
        async move {
            let relay = async {
                self.stats()
                    .with_trace(&mut metadata, |metadata, id, guard| {
                        self.relay_udp_traced(
                            metadata, first, packets, lifetime, on_upload, write_back, id, guard,
                        )
                    })
                    .await
            };
            self.forward_inbound(inbound, self.trace_flow("udp", relay))
                .await
        }
    }

    #[allow(clippy::too_many_arguments)]
    async fn relay_udp_traced<
        R: Clone + Send,
        F: Future<Output = io::Result<UdpWriteBack>> + Send,
    >(
        &self,
        metadata: &mut Metadata,
        first: UdpPacket<R>,
        packets: &mut impl PacketSource<UdpPacket<R>>,
        lifetime: UdpSessionLifetime,
        on_upload: fn(&R),
        write_back: impl Fn(R, SocketAddr, Cow<'_, [u8]>) -> F + Send,
        trace_id: Option<uuid::Uuid>,
        trace_guard: Option<FlowTraceGuard>,
    ) -> io::Result<()> {
        if !self.accepts_udp_target(&first.target) {
            notes::finish("invalid-udp-destination");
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
        let buffered = self.sniff_udp(metadata, &first.payload, packets).await;
        notes::mark(
            "sniff",
            if metadata.sniff_host.is_empty() {
                "unmatched"
            } else {
                "matched"
            },
        );
        Self::apply_dns_mapping(self.resolver(), metadata);
        #[cfg(feature = "mitm")]
        if let Some(runtime) = self.mitm_runtime()
            && should_downgrade_quic(&runtime, metadata, &first.payload, &buffered)
        {
            notes::finish("quic-downgrade");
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
        let matched = match self.match_inbound(metadata).await {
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
        let mut outbound = match self
            .dial_udp_route(metadata, &matched, &first.resolver, trace_guard.as_ref())
            .await
        {
            Ok(dial) => dial,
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
        };
        let destination = outbound.destination;
        let resolution = outbound.resolution;
        outbound.record_destination(metadata);
        if let Some(guard) = trace_guard.as_ref() {
            guard.mark_tracker_attached(&outbound.chain);
        }
        let tracker_params = NewTrackerParams {
            metadata: std::mem::take(metadata),
            chains: outbound.chain,
            provider_chains: outbound.provider_chain,
            rule: matched.rule_name,
            rule_payload: matched.rule_payload,
            initial_upload: 0,
            initial_download: 0,
            push_to_manager: true,
        };
        let tracker = UdpTracker(self.track_route(tracker_params, trace_id));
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
        let mut destinations = UdpDestinations::default();
        let initial = destinations.remember(first.target, destination);
        drop(first.resolver);
        let route = Mutex::new((destinations, first.reply.clone()));
        let activity = Mutex::new(Instant::now());
        let raw = socket.raw_datagram();
        let trace_ref = trace_guard.as_ref().map(FlowTraceGuard::trace);
        let observe = self.notes().is_some();
        let upload = async {
            initial?;
            let mut ready = Some((first.payload, first.reply, destination));
            let mut buffered = buffered.into_iter();
            loop {
                let (payload, reply, addr) = if let Some(first) = ready.take() {
                    first
                } else {
                    let Some(packet) = (match buffered.next() {
                        Some(packet) => {
                            // IntoIter keeps the sniff queue allocation even
                            // when empty. Release it before the last send.
                            if buffered.len() == 0 {
                                buffered = Default::default();
                            }
                            Some(packet)
                        }
                        None => packets.recv().await,
                    }) else {
                        break;
                    };
                    // A reused session sends replies through the last processed ingress.
                    let cached = {
                        let mut route = route.lock().expect("UDP route");
                        route.1 = packet.reply.clone();
                        route.0.destination(&packet.target)
                    };
                    let addr = if let Some(cached) = cached {
                        cached
                    } else {
                        // Only a new destination needs resolver state. Don't keep
                        // space for it throughout each 60-second idle interval.
                        let Ok(addr) = Box::pin(Self::resolve_udp_packet(
                            &packet.resolver,
                            &packet.target,
                            socket.as_ref(),
                            resolution,
                        ))
                        .await
                        else {
                            notes::udp(|udp| udp.lookup_errors += 1);
                            continue;
                        };
                        route
                            .lock()
                            .expect("UDP route")
                            .0
                            .remember(packet.target, addr)?;
                        addr
                    };
                    (packet.payload, packet.reply, addr)
                };
                let sent = match raw {
                    Some(raw) => raw.send_to(&payload, addr).await,
                    None => socket.send_to(&payload, addr).await,
                };
                if let Ok(size) = sent {
                    if observe {
                        notes::udp(|udp| {
                            udp.send_accepted += 1;
                            udp.empty_sends += u64::from(payload.is_empty());
                        });
                    }
                    on_upload(&reply);
                    tracker.0.record_upload(size as i64);
                    *activity.lock().expect("UDP activity") = Instant::now();
                } else {
                    notes::udp(|udp| udp.send_errors += 1);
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
            let idle = sleep(IDLE_TIMEOUT);
            tokio::pin!(idle);
            let mut first_reply_recorded = trace_ref.is_none();
            let route = &route;
            let tracker = &tracker;
            let mut prepare = move |from, payload: Cow<'_, [u8]>| {
                let (source, reply) = {
                    let route = route.lock().expect("UDP route");
                    (route.0.restore(from), route.1.clone())
                };
                if observe {
                    notes::udp(|udp| udp.replies += 1);
                }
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
                write_back(reply, source, payload)
            };
            loop {
                let receive = async {
                    if let Some(raw) = raw {
                        return raw
                            .recv_with(|peer, data| prepare(peer, Cow::Borrowed(data)))
                            .await;
                    }
                    if let Some(read) = socket.recv_owned() {
                        let (payload, from) = read.await?;
                        return Ok(prepare(from, Cow::Owned(payload)));
                    }
                    let buffer = buffer.get_or_insert_with(|| {
                        PooledBuffer::new_unzeroed(socket.recv_buffer_size())
                    });
                    let (size, from) = socket.recv_from(buffer).await?;
                    Ok(prepare(from, Cow::Borrowed(&buffer[..size])))
                };
                let Some(packet) = receive_until_idle(receive, idle.as_mut(), &activity).await
                else {
                    notes::finish("idle-timeout");
                    idle_expired.store(true, std::sync::atomic::Ordering::Release);
                    return Ok(());
                };
                let write = packet.inspect_err(|error| {
                    notes::udp(|udp| match error.kind() {
                        io::ErrorKind::TimedOut => udp.receive_timeouts += 1,
                        _ => udp.receive_errors += 1,
                    });
                })?;
                let result = write_reply(std::pin::pin!(write), idle.as_mut()).await?;
                if observe {
                    notes::udp(|udp| match result {
                        UdpWriteBack::Accepted => udp.writeback_accepted += 1,
                        UdpWriteBack::QueueFull => udp.writeback_queue_full += 1,
                        UdpWriteBack::IncompatibleFamily => udp.incompatible_family += 1,
                    });
                }
                *activity.lock().expect("UDP activity") = Instant::now();
            }
        };
        let result = tokio::select! {
            biased;
            () = cancel.notified() => {
                notes::finish("cancelled");
                Ok(())
            },
            result = download => result,
            result = upload => result,
        };
        // Release the destination tables before allocating any diagnostics.
        drop(route);
        if let Err(error) = &result
            && error.kind() == io::ErrorKind::OutOfMemory
        {
            self.log_udp_memory_error();
        }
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

    // Keep retry state and any host override out of the long-lived packet loop.
    async fn dial_udp_route(
        &self,
        metadata: &Metadata,
        matched: &MatchOutcome,
        resolver: &Arc<DnsResolver>,
        trace_guard: Option<&FlowTraceGuard>,
    ) -> io::Result<TrackedDatagram> {
        let mut ctx = self.dial_context();
        ctx.resolver = resolver.clone();
        let pure = (!metadata.host.is_empty()).then(|| metadata.pure());
        let dial_metadata = pure.as_ref().unwrap_or(metadata);
        let mut retry = DialRetry::new();
        let mut attempt_num = 0u32;
        loop {
            attempt_num = attempt_num.saturating_add(1);
            let attempt_start = trace_guard.map(|_| std::time::Instant::now());
            let result = retry
                .attempt(
                    matched.adapter.dial_datagram(dial_metadata, &ctx),
                    |error| {
                        self.log_dial_error(matched, metadata, error);
                        if let (Some(guard), Some(start)) = (trace_guard, attempt_start) {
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
                self.stats().notify_dial_failure(matched, metadata, error);
            }
            if let Some(dial) = result? {
                if let (Some(guard), Some(start)) = (trace_guard, attempt_start) {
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
                return Ok(dial);
            }
        }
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
    use tokio::sync::oneshot;

    use super::*;

    #[test]
    fn udp_mapping_preserves_each_port_and_the_first_reverse_lease() {
        let mut map = UdpDestinations::default();
        let resolved = SocketAddr::from(([127, 0, 0, 1], 4000));
        for (host, port) in [
            ("peer.test", 4000),
            ("198.18.0.12", 4001),
            ("198.18.0.13", 4002),
        ] {
            map.remember(SocksAddr::parse_host_port(host, port), resolved)
                .unwrap();
        }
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

    #[test]
    fn domain_leases_survive_growth_without_changing_the_address_family() {
        let mut map = UdpDestinations::default();
        let addresses = ["::1", "::ffff:192.0.2.4", "192.0.2.5", "2001:db8::6"];
        for i in 0..8192 {
            let ip = addresses[i % addresses.len()].parse().unwrap();
            map.remember(
                SocksAddr::Domain(format!("{i}.test"), 53),
                SocketAddr::new(ip, 53),
            )
            .unwrap();
        }
        for i in (0..8192).rev() {
            let original: IpAddr = addresses[i % addresses.len()].parse().unwrap();
            let target = SocksAddr::Domain(format!("{i}.test"), 443);
            assert_eq!(
                map.destination(&target),
                Some(SocketAddr::new(original.to_canonical(), 443))
            );
        }
    }

    #[test]
    fn direct_and_translated_destinations_keep_the_first_reply_address() {
        let initial = "127.0.0.1:80".parse().unwrap();
        for (real, alias) in [
            ("192.0.2.5:443", "198.18.0.2:443"),
            ("[2001:db8::5]:443", "[fd00::2]:443"),
        ] {
            let real: SocketAddr = real.parse().unwrap();
            let alias: SocketAddr = alias.parse().unwrap();
            for (first, second) in [(real, alias), (alias, real)] {
                let mut map = UdpDestinations::default();
                map.remember(SocksAddr::from_socket_addr(initial), initial)
                    .unwrap();
                for source in [first, second] {
                    map.remember(SocksAddr::from_socket_addr(source), real)
                        .unwrap();
                }
                for source in [real, alias] {
                    let target = SocksAddr::from_socket_addr(SocketAddr::new(source.ip(), 53));
                    assert_eq!(
                        map.destination(&target),
                        Some(SocketAddr::new(real.ip(), 53))
                    );
                }
                assert_eq!(map.restore(real), first);
                assert_eq!(map.restore(initial), initial);
            }
        }
    }

    #[tokio::test]
    async fn upload_renews_a_pending_datagram_read() {
        let activity = Mutex::new(Instant::now());
        let (send, response) = oneshot::channel();
        let packet = (7, SocketAddr::from(([127, 0, 0, 1], 53)));
        let receive = async { response.await.map_err(io::Error::other) };
        let mut idle = std::pin::pin!(tokio::time::sleep_until(Instant::now() - IDLE_TIMEOUT));
        let mut read = std::pin::pin!(receive_until_idle(receive, idle.as_mut(), &activity));

        poll_fn(|cx| {
            assert!(read.as_mut().poll(cx).is_pending());
            *activity.lock().unwrap() = Instant::now();
            assert!(read.as_mut().poll(cx).is_pending());
            Poll::Ready(())
        })
        .await;

        // An actor can complete its original receive after the upload has renewed the idle timer.
        send.send(packet).unwrap();
        assert_eq!(read.await.unwrap().unwrap(), packet);
    }
}
