use std::{cmp, mem, net::SocketAddr};

use tracing::trace;

use super::{
    mtud::MtuDiscovery,
    pacing::Pacer,
    spaces::{PacketSpace, SentPacket},
};
use crate::{Duration, Instant, TIMER_GRANULARITY, TransportConfig, congestion, packet::SpaceId};

#[cfg(feature = "qlog")]
use qlog::events::{ExData, quic::RecoveryMetricsUpdated};

/// Description of a particular network path
pub(super) struct PathData {
    pub(super) remote: SocketAddr,
    pub(super) rtt: RttEstimator,
    /// Whether we're enabling ECN on outgoing packets
    pub(super) sending_ecn: bool,
    /// Congestion controller state
    pub(super) congestion: Box<dyn congestion::Controller>,
    controller_revision: u64,
    /// Pacing state
    pub(super) pacing: Pacer,
    pub(super) challenge: Option<u64>,
    pub(super) challenge_pending: bool,
    /// Whether we're certain the peer can both send and receive on this address
    ///
    /// Initially equal to `use_stateless_retry` for servers, and becomes false again on every
    /// migration. Always true for clients.
    pub(super) validated: bool,
    /// Total size of all UDP datagrams sent on this path
    pub(super) total_sent: u64,
    /// Total size of all UDP datagrams received on this path
    pub(super) total_recvd: u64,
    /// The state of the MTU discovery process
    pub(super) mtud: MtuDiscovery,
    /// Packet number of the first packet sent after an RTT sample was collected on this path
    ///
    /// Used in persistent congestion determination.
    pub(super) first_packet_after_rtt_sample: Option<(SpaceId, u64)>,
    pub(super) in_flight: InFlight,
    /// Number of the first packet sent on this path
    ///
    /// Used to determine whether a packet was sent on an earlier path. Insufficient to determine if
    /// a packet was sent on a later path.
    first_packet: Option<u64>,

    /// Snapshot of the qlog recovery metrics
    #[cfg(feature = "qlog")]
    recovery_metrics: RecoveryMetrics,

    /// Tag uniquely identifying a path in a connection
    generation: u64,
}

impl PathData {
    pub(super) fn new(
        remote: SocketAddr,
        allow_mtud: bool,
        peer_max_udp_payload_size: Option<u16>,
        generation: u64,
        now: Instant,
        config: &TransportConfig,
    ) -> Self {
        let mut controller_revision = 0;
        let congestion = build_controller(config, &mut controller_revision, now);
        Self {
            remote,
            rtt: RttEstimator::from_config(config),
            sending_ecn: true,
            pacing: Pacer::new(
                config.initial_rtt,
                congestion.initial_window(),
                config.get_initial_mtu(),
                config.max_outgoing_bytes_per_second,
                now,
            ),
            congestion,
            controller_revision,
            challenge: None,
            challenge_pending: false,
            validated: false,
            total_sent: 0,
            total_recvd: 0,
            mtud: config
                .mtu_discovery_config
                .as_ref()
                .filter(|_| allow_mtud)
                .map_or_else(
                    || MtuDiscovery::disabled(config.get_initial_mtu(), config.min_mtu),
                    |mtud_config| {
                        MtuDiscovery::new(
                            config.get_initial_mtu(),
                            config.min_mtu,
                            peer_max_udp_payload_size,
                            mtud_config.clone(),
                        )
                    },
                ),
            first_packet_after_rtt_sample: None,
            in_flight: InFlight::new(),
            first_packet: None,
            #[cfg(feature = "qlog")]
            recovery_metrics: RecoveryMetrics::default(),
            generation,
        }
    }

    pub(super) fn from_previous(
        remote: SocketAddr,
        prev: &Self,
        generation: u64,
        now: Instant,
    ) -> Self {
        let mut congestion = prev.congestion.clone_box();
        for space in SpaceId::iter() {
            congestion.on_tracking_reset(space as u8);
        }
        let smoothed_rtt = prev.rtt.get();
        Self {
            remote,
            rtt: prev.rtt,
            pacing: Pacer::new(
                smoothed_rtt,
                congestion.window(),
                prev.current_mtu(),
                prev.pacing.max_bytes_per_second(),
                now,
            ),
            sending_ecn: true,
            congestion,
            controller_revision: prev.controller_revision,
            challenge: None,
            challenge_pending: false,
            validated: false,
            total_sent: 0,
            total_recvd: 0,
            mtud: prev.mtud.clone(),
            first_packet_after_rtt_sample: prev.first_packet_after_rtt_sample,
            in_flight: InFlight::new(),
            first_packet: None,
            #[cfg(feature = "qlog")]
            recovery_metrics: prev.recovery_metrics.clone(),
            generation,
        }
    }

    /// Carry the selected JLS sender across a validated path change.
    pub(super) fn finish_jls_migration(
        &mut self,
        previous: &mut Self,
        now: Instant,
        config: &TransportConfig,
    ) {
        // A bandwidth negotiation may have selected a new controller during validation.
        if self.controller_revision == previous.controller_revision {
            mem::swap(&mut self.congestion, &mut previous.congestion);
        }
        self.rtt = RttEstimator::from_config(config);
        self.first_packet_after_rtt_sample = None;
        self.congestion.on_tracking_reset(SpaceId::Data as u8);
        self.congestion.on_path_takeover(&self.rtt);
        self.pacing = Pacer::new(
            self.rtt.get(),
            self.congestion.window(),
            self.current_mtu(),
            config.max_outgoing_bytes_per_second,
            now,
        );
    }

    /// Resets RTT, congestion control, pacing and MTU states.
    ///
    /// This is useful when it is known the underlying path has changed.
    pub(super) fn reset(&mut self, now: Instant, config: &TransportConfig) {
        self.rtt = RttEstimator::from_config(config);
        self.controller_revision = 0;
        self.congestion = build_controller(config, &mut self.controller_revision, now);
        self.mtud.reset(config.get_initial_mtu(), config.min_mtu);
        self.pacing = Pacer::new(
            self.rtt.get(),
            self.congestion.initial_window(),
            self.current_mtu(),
            config.max_outgoing_bytes_per_second,
            now,
        );
    }

    /// Replace the controller and its pacing state while keeping the path's recovery state.
    pub(super) fn update_controller(&mut self, now: Instant, config: &TransportConfig) -> bool {
        let Some(factory) = config
            .congestion_controller_switch
            .as_ref()
            .and_then(|switch| switch.changed(&mut self.controller_revision))
        else {
            return false;
        };
        let mtu = self.current_mtu();
        self.congestion = factory.build(now, mtu);
        self.congestion.on_path_takeover(&self.rtt);
        self.pacing = Pacer::new(
            self.rtt.get(),
            self.congestion.window(),
            mtu,
            config.max_outgoing_bytes_per_second,
            now,
        );
        true
    }

    /// Indicates whether we're a server that hasn't validated the peer's address and hasn't
    /// received enough data from the peer to permit sending `bytes_to_send` additional bytes
    pub(super) fn anti_amplification_blocked(&self, bytes_to_send: u64) -> bool {
        !self.validated && self.total_recvd * 3 < self.total_sent + bytes_to_send
    }

    /// Returns the path's current MTU
    pub(super) fn current_mtu(&self) -> u16 {
        self.mtud.current_mtu()
    }

    /// Account for transmission of `packet` with number `pn` in `space`
    pub(super) fn sent(&mut self, pn: u64, packet: SentPacket, space: &mut PacketSpace) {
        self.in_flight.insert(&packet);
        if self.first_packet.is_none() {
            self.first_packet = Some(pn);
        }
        if let Some(forgotten) = space.sent(pn, packet) {
            self.remove_in_flight(&forgotten);
        }
    }

    /// Remove `packet` with number `pn` from this path's congestion control counters, or return
    /// `false` if `pn` was sent before this path was established.
    pub(super) fn remove_in_flight(&mut self, packet: &SentPacket) -> bool {
        if packet.path_generation != self.generation {
            return false;
        }
        self.in_flight.remove(packet);
        true
    }

    #[cfg(feature = "qlog")]
    pub(super) fn qlog_recovery_metrics(
        &mut self,
        pto_count: u32,
    ) -> Option<RecoveryMetricsUpdated> {
        let controller_metrics = self.congestion.metrics();

        let metrics = RecoveryMetrics {
            min_rtt: Some(self.rtt.min),
            smoothed_rtt: Some(self.rtt.get()),
            latest_rtt: Some(self.rtt.latest),
            rtt_variance: Some(self.rtt.var),
            pto_count: Some(pto_count),
            bytes_in_flight: Some(self.in_flight.bytes),
            packets_in_flight: Some(self.in_flight.ack_eliciting),

            congestion_window: Some(controller_metrics.congestion_window),
            ssthresh: controller_metrics.ssthresh,
            pacing_rate: controller_metrics.pacing_rate,
        };

        let event = metrics.to_qlog_event(&self.recovery_metrics);
        self.recovery_metrics = metrics;
        event
    }

    /// Whether `packet` counts toward this path's bytes in flight
    pub(super) fn is_in_flight(&self, packet: &SentPacket) -> bool {
        packet.size != 0 && packet.path_generation == self.generation
    }

    pub(super) fn generation(&self) -> u64 {
        self.generation
    }
}

fn build_controller(
    config: &TransportConfig,
    revision: &mut u64,
    now: Instant,
) -> Box<dyn congestion::Controller> {
    config
        .congestion_controller_switch
        .as_ref()
        .and_then(|switch| switch.changed(revision))
        .unwrap_or_else(|| config.congestion_controller_factory.clone())
        .build(now, config.get_initial_mtu())
}

/// Congestion metrics as described in [`recovery_metrics_updated`].
///
/// [`recovery_metrics_updated`]: https://datatracker.ietf.org/doc/html/draft-ietf-quic-qlog-quic-events.html#name-recovery_metrics_updated
#[cfg(feature = "qlog")]
#[derive(Default, Clone, PartialEq)]
#[non_exhaustive]
struct RecoveryMetrics {
    pub min_rtt: Option<Duration>,
    pub smoothed_rtt: Option<Duration>,
    pub latest_rtt: Option<Duration>,
    pub rtt_variance: Option<Duration>,
    pub pto_count: Option<u32>,
    pub bytes_in_flight: Option<u64>,
    pub packets_in_flight: Option<u64>,
    pub congestion_window: Option<u64>,
    pub ssthresh: Option<u64>,
    pub pacing_rate: Option<u64>,
}

#[cfg(feature = "qlog")]
impl RecoveryMetrics {
    /// Retain only values that have been updated since the last snapshot.
    fn retain_updated(&self, previous: &Self) -> Self {
        macro_rules! keep_if_changed {
            ($name:ident) => {
                if previous.$name == self.$name {
                    None
                } else {
                    self.$name
                }
            };
        }

        Self {
            min_rtt: keep_if_changed!(min_rtt),
            smoothed_rtt: keep_if_changed!(smoothed_rtt),
            latest_rtt: keep_if_changed!(latest_rtt),
            rtt_variance: keep_if_changed!(rtt_variance),
            pto_count: keep_if_changed!(pto_count),
            bytes_in_flight: keep_if_changed!(bytes_in_flight),
            packets_in_flight: keep_if_changed!(packets_in_flight),
            congestion_window: keep_if_changed!(congestion_window),
            ssthresh: keep_if_changed!(ssthresh),
            pacing_rate: keep_if_changed!(pacing_rate),
        }
    }

    /// Emit a `MetricsUpdated` event containing only updated values
    fn to_qlog_event(&self, previous: &Self) -> Option<RecoveryMetricsUpdated> {
        let updated = self.retain_updated(previous);

        if updated == Self::default() {
            return None;
        }

        Some(RecoveryMetricsUpdated {
            ex_data: ExData::default(),
            min_rtt: updated.min_rtt.map(|rtt| rtt.as_micros() as f32 / 1000.0),
            smoothed_rtt: updated
                .smoothed_rtt
                .map(|rtt| rtt.as_micros() as f32 / 1000.0),
            latest_rtt: updated
                .latest_rtt
                .map(|rtt| rtt.as_micros() as f32 / 1000.0),
            rtt_variance: updated
                .rtt_variance
                .map(|rtt| rtt.as_micros() as f32 / 1000.0),
            pto_count: updated
                .pto_count
                .map(|count| count.try_into().unwrap_or(u16::MAX)),
            bytes_in_flight: updated.bytes_in_flight,
            packets_in_flight: updated.packets_in_flight,
            congestion_window: updated.congestion_window,
            ssthresh: updated.ssthresh,
            pacing_rate: updated.pacing_rate,
        })
    }
}

/// RTT estimation for a particular network path
#[derive(Copy, Clone)]
pub struct RttEstimator {
    /// The most recent RTT measurement made when receiving an ack for a previously unacked packet
    latest: Duration,
    /// The smoothed RTT of the connection, computed as described in RFC6298
    smoothed: Option<Duration>,
    /// The RTT variance, computed as described in RFC6298
    var: Duration,
    /// The minimum RTT seen in the connection, ignoring ack delay.
    min: Duration,
    jls: bool,
    last_acked_send_time: Option<Instant>,
}

impl RttEstimator {
    pub(crate) const JLS_INITIAL_RTT: Duration = Duration::from_millis(100);

    pub(crate) fn from_config(config: &TransportConfig) -> Self {
        let mut rtt = Self::new(config.initial_rtt);
        rtt.jls = config.jls_recovery;
        rtt
    }

    pub(crate) fn new(initial_rtt: Duration) -> Self {
        Self {
            latest: initial_rtt,
            smoothed: None,
            var: initial_rtt / 2,
            min: initial_rtt,
            jls: false,
            last_acked_send_time: None,
        }
    }

    /// The current best RTT estimation.
    pub fn get(&self) -> Duration {
        self.smoothed.unwrap_or(self.latest)
    }

    pub(crate) fn latest(&self) -> Duration {
        self.latest
    }

    /// The smoothed RTT once measured, or the initial RTT on a JLS QUIC path.
    pub fn smoothed(&self) -> Option<Duration> {
        self.smoothed.or_else(|| self.jls.then_some(self.latest))
    }

    /// Conservative estimate of RTT
    ///
    /// Takes the maximum of smoothed and latest RTT, as recommended
    /// in 6.1.2 of the recovery spec (draft 29).
    pub fn conservative(&self) -> Duration {
        self.get().max(self.latest)
    }

    /// Minimum RTT registered so far for this estimator.
    pub fn min(&self) -> Duration {
        self.min
    }

    // PTO computed as described in RFC9002#6.2.1
    pub(crate) fn pto_base(&self) -> Duration {
        if self.jls && self.smoothed.is_none() {
            return 2 * Self::JLS_INITIAL_RTT;
        }
        self.get() + cmp::max(4 * self.var, TIMER_GRANULARITY)
    }

    pub(crate) fn pto_with_ack_delay(&self, max_ack_delay: Duration) -> Duration {
        if self.jls && self.smoothed.is_none() {
            return self.pto_base();
        }
        self.pto_base() + max_ack_delay
    }

    pub(crate) fn update_from_ack(
        &mut self,
        sent: Instant,
        received: Instant,
        ack_delay: Duration,
    ) {
        if self.jls {
            if self.last_acked_send_time.is_some_and(|last| sent < last) {
                return;
            }
            self.last_acked_send_time = Some(sent);
        }
        self.update(ack_delay, received.saturating_duration_since(sent));
    }

    pub(crate) fn update_from_retry(&mut self, elapsed: Duration) {
        self.update(Duration::ZERO, elapsed.max(Duration::from_millis(5)));
    }

    pub(crate) fn update(&mut self, ack_delay: Duration, rtt: Duration) {
        if self.jls {
            self.update_jls(ack_delay, rtt);
            return;
        }
        self.latest = rtt;
        // min_rtt ignores ack delay.
        self.min = cmp::min(self.min, self.latest);
        // Based on RFC6298.
        if let Some(smoothed) = self.smoothed {
            let adjusted_rtt = if self.min + ack_delay <= self.latest {
                self.latest - ack_delay
            } else {
                self.latest
            };
            let var_sample = smoothed.abs_diff(adjusted_rtt);
            self.var = (3 * self.var + var_sample) / 4;
            self.smoothed = Some((7 * smoothed + adjusted_rtt) / 8);
        } else {
            self.smoothed = Some(self.latest);
            self.var = self.latest / 2;
            self.min = self.latest;
        }
    }

    fn update_jls(&mut self, ack_delay: Duration, rtt: Duration) {
        if rtt.is_zero() {
            return;
        }
        self.min = self.smoothed.map_or(rtt, |_| self.min.min(rtt));
        self.latest = if rtt - self.min >= ack_delay {
            rtt - ack_delay
        } else {
            rtt
        };
        if let Some(smoothed) = self.smoothed {
            // The Go estimator truncates to microseconds before applying float32 weights.
            let variation = smoothed.abs_diff(self.latest).as_micros() as f32;
            self.var = Duration::from_micros(
                (0.75 * self.var.as_micros() as f32 + 0.25 * variation) as u64,
            );
            self.smoothed = Some(Duration::from_micros(
                (0.875 * smoothed.as_micros() as f32 + 0.125 * self.latest.as_micros() as f32)
                    as u64,
            ));
        } else {
            self.smoothed = Some(self.latest);
            self.var = self.latest / 2;
        }
    }
}

#[derive(Default)]
pub(crate) struct PathResponses {
    pending: Vec<PathResponse>,
}

impl PathResponses {
    pub(crate) fn push(&mut self, packet: u64, token: u64, remote: SocketAddr) {
        /// Arbitrary permissive limit to prevent abuse
        const MAX_PATH_RESPONSES: usize = 16;
        let response = PathResponse {
            packet,
            token,
            remote,
        };
        let existing = self.pending.iter_mut().find(|x| x.remote == remote);
        if let Some(existing) = existing {
            // Update a queued response
            if existing.packet <= packet {
                *existing = response;
            }
            return;
        }
        if self.pending.len() < MAX_PATH_RESPONSES {
            self.pending.push(response);
        } else {
            // We don't expect to ever hit this with well-behaved peers, so we don't bother dropping
            // older challenges.
            trace!("ignoring excessive PATH_CHALLENGE");
        }
    }

    pub(crate) fn pop_off_path(&mut self, remote: SocketAddr) -> Option<(u64, SocketAddr)> {
        let response = *self.pending.last()?;
        if response.remote == remote {
            // We don't bother searching further because we expect that the on-path response will
            // get drained in the immediate future by a call to `pop_on_path`
            return None;
        }
        self.pending.pop();
        Some((response.token, response.remote))
    }

    pub(crate) fn pop_on_path(&mut self, remote: SocketAddr) -> Option<u64> {
        let response = *self.pending.last()?;
        if response.remote != remote {
            // We don't bother searching further because we expect that the off-path response will
            // get drained in the immediate future by a call to `pop_off_path`
            return None;
        }
        self.pending.pop();
        Some(response.token)
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.pending.is_empty()
    }
}

#[derive(Copy, Clone)]
struct PathResponse {
    /// The packet number the corresponding PATH_CHALLENGE was received in
    packet: u64,
    token: u64,
    /// The address the corresponding PATH_CHALLENGE was received from
    remote: SocketAddr,
}

/// Summary statistics of packets that have been sent on a particular path, but which have not yet
/// been acked or deemed lost
pub(super) struct InFlight {
    /// Sum of the sizes of all sent packets considered "in flight" by congestion control
    ///
    /// The size does not include IP or UDP overhead. Packets only containing ACK frames do not
    /// count towards this to ensure congestion control does not impede congestion feedback.
    pub(super) bytes: u64,
    /// Number of packets in flight containing frames other than ACK and PADDING
    ///
    /// This can be 0 even when bytes is not 0 because PADDING frames cause a packet to be
    /// considered "in flight" by congestion control. However, if this is nonzero, bytes will always
    /// also be nonzero.
    pub(super) ack_eliciting: u64,
}

impl InFlight {
    fn new() -> Self {
        Self {
            bytes: 0,
            ack_eliciting: 0,
        }
    }

    fn insert(&mut self, packet: &SentPacket) {
        self.bytes += u64::from(packet.size);
        self.ack_eliciting += u64::from(packet.ack_eliciting);
    }

    /// Update counters to account for a packet becoming acknowledged, lost, or abandoned
    fn remove(&mut self, packet: &SentPacket) {
        self.bytes -= u64::from(packet.size);
        self.ack_eliciting -= u64::from(packet.ack_eliciting);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn jls_migration_preserves_pinned_sender_window_and_resets_rtt() {
        let now = Instant::now();
        let sample = Duration::from_millis(20);
        let mut config = TransportConfig::default();
        config.jls_recovery();
        let mut previous = PathData::new(
            "127.0.0.1:12345".parse().unwrap(),
            true,
            None,
            0,
            now,
            &config,
        );
        previous.rtt.update(Duration::ZERO, sample);
        for number in 0..8 {
            let packet = congestion::TrackedPacket::new(SpaceId::Data, number);
            previous.congestion.on_tracked_send(now, packet, 1280, 1280);
            previous.congestion.on_tracked_ack(packet, 1280);
            previous
                .congestion
                .on_recovery_batch(now + sample, 100_000, &previous.rtt);
        }
        let migrated_at = now + Duration::from_millis(30);
        let mut path = PathData::new(
            "127.0.0.2:23456".parse().unwrap(),
            true,
            Some(1400),
            1,
            migrated_at,
            &config,
        );
        let expected: Vec<_> =
            include_str!("../../../../rust/app-cases/fixtures/shadowquic-migration-trace.txt")
                .lines()
                .map(|line| {
                    let values: Vec<_> = line.split_ascii_whitespace().collect();
                    (
                        values[1].parse::<u64>().unwrap(),
                        Duration::from_nanos(values[3].parse().unwrap()),
                    )
                })
                .collect();
        assert_eq!(
            (previous.congestion.window(), previous.rtt.get()),
            expected[0]
        );
        assert_ne!(path.congestion.window(), previous.congestion.window());
        path.finish_jls_migration(&mut previous, migrated_at, &config);
        assert_eq!((path.congestion.window(), path.rtt.get()), expected[1]);
    }

    #[test]
    fn jls_migration_keeps_a_controller_selected_during_validation() {
        use std::sync::Arc;

        let now = Instant::now();
        let switch = congestion::ControllerSwitch::default();
        let mut config = TransportConfig::default();
        config
            .jls_recovery()
            .congestion_controller_switch(switch.clone());
        let mut previous = PathData::new(
            "127.0.0.1:12345".parse().unwrap(),
            true,
            None,
            0,
            now,
            &config,
        );
        let mut candidate = PathData::new(
            "127.0.0.2:23456".parse().unwrap(),
            true,
            None,
            1,
            now,
            &config,
        );
        assert_eq!(previous.congestion.window(), 32 * 1280);
        switch.select(Arc::new(congestion::MetaBbrV1Config::new(8)));
        assert!(candidate.update_controller(now, &config));
        candidate.finish_jls_migration(&mut previous, now, &config);
        assert_eq!(candidate.congestion.window(), 8 * 1280);
        assert!(!candidate.update_controller(now, &config));
    }

    #[test]
    fn reset_refreshes_pacer_budget() {
        let now = Instant::now();
        let config = TransportConfig::default();
        let remote = "203.0.113.1:4433".parse().unwrap();
        let mut path = PathData::new(remote, true, None, 0, now, &config);
        let mtu = path.current_mtu();
        let window = path.congestion.window();

        for _ in 0..1000 {
            if path
                .pacing
                .delay(path.rtt.get(), mtu.into(), mtu, window, now)
                .is_some()
            {
                break;
            }
            path.pacing.on_transmit(mtu);
        }
        assert!(
            path.pacing
                .delay(path.rtt.get(), mtu.into(), mtu, window, now)
                .is_some()
        );

        path.reset(now, &config);

        assert_eq!(
            path.pacing.delay(
                path.rtt.get(),
                path.current_mtu().into(),
                path.current_mtu(),
                path.congestion.window(),
                now
            ),
            None
        );
    }
}
