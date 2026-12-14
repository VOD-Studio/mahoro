//! Logic for controlling the rate at which data is sent

use crate::Instant;
use crate::{connection::RttEstimator, packet::SpaceId};
use std::any::Any;
#[cfg(not(target_has_atomic = "64"))]
use portable_atomic::AtomicU64;
#[cfg(target_has_atomic = "64")]
use std::sync::atomic::AtomicU64;
use std::sync::{Arc, Mutex, atomic::Ordering};

mod bbr;
mod brutal;
mod cubic;
mod meta_bbr_v1;
mod meta_bbr_v2;
mod meta_cubic;
mod meta_pacer;
mod new_reno;

pub use bbr::{Bbr, BbrConfig};
pub use brutal::{Brutal, BrutalConfig};
pub use cubic::{Cubic, CubicConfig};
pub use meta_bbr_v1::MetaBbrV1Config;
pub use meta_bbr_v2::{BbrProfile, MetaBbrV2Config};
pub use meta_cubic::MetaCubicConfig;
pub use new_reno::{NewReno, NewRenoConfig};

/// Common interface for different congestion controllers
pub trait Controller: Send + Sync {
    /// One or more packets were just sent
    #[allow(unused_variables)]
    fn on_sent(&mut self, now: Instant, bytes: u64, last_packet_number: u64) {}

    /// Record the time and amount of data in flight after an individual packet was sent.
    #[allow(unused_variables)]
    fn on_tracked_send(&mut self, now: Instant, packet: TrackedPacket, in_flight: u64, bytes: u64) {
    }

    /// Record delivery of an individual congestion-controlled packet before RTT is updated.
    #[allow(unused_variables)]
    fn on_tracked_ack(&mut self, packet: TrackedPacket, bytes: u64) {}

    /// Record loss of an individual congestion-controlled packet.
    #[allow(unused_variables)]
    fn on_tracked_loss(&mut self, packet: TrackedPacket, bytes: u64) {}

    /// Report a packet loss or ECN mark that contributes to congestion control.
    #[allow(unused_variables)]
    fn on_tracked_congestion(&mut self, packet: TrackedPacket) {}

    /// Report a new RTT sample before processing losses and acknowledgements from the ACK frame.
    #[allow(unused_variables)]
    fn on_rtt_sample(&mut self, rtt: &RttEstimator) {}

    /// Discard tracked sends when a packet number space is reset or retired.
    #[allow(unused_variables)]
    fn on_tracking_reset(&mut self, space: u8) {}

    /// Finish processing a batch of delivered and lost packets with the updated RTT.
    #[allow(unused_variables)]
    fn on_recovery_batch(&mut self, now: Instant, prior_in_flight: u64, rtt: &RttEstimator) {}

    /// Packet deliveries were confirmed
    ///
    /// `app_limited` indicates whether the connection was blocked on outgoing
    /// application data prior to receiving these acknowledgements.
    #[allow(unused_variables)]
    fn on_ack(
        &mut self,
        now: Instant,
        sent: Instant,
        bytes: u64,
        app_limited: bool,
        rtt: &RttEstimator,
    ) {
    }

    /// Packets are acked in batches, all with the same `now` argument. This indicates one of those batches has completed.
    #[allow(unused_variables)]
    fn on_end_acks(
        &mut self,
        now: Instant,
        in_flight: u64,
        app_limited: bool,
        largest_packet_num_acked: Option<u64>,
    ) {
    }

    /// Packets were deemed lost or marked congested
    ///
    /// `in_persistent_congestion` indicates whether all packets sent within the persistent
    /// congestion threshold period ending when the most recent packet in this batch was sent were
    /// lost.
    /// `lost_bytes` indicates how many bytes were lost. This value will be 0 for ECN triggers.
    fn on_congestion_event(
        &mut self,
        now: Instant,
        sent: Instant,
        is_persistent_congestion: bool,
        is_ecn: bool,
        lost_bytes: u64,
    );

    /// Packets were incorrectly deemed lost
    ///
    /// This function is called when all packets that were deemed lost (for instance because
    /// of packet reordering) are acknowledged after the congestion event was raised.
    fn on_spurious_congestion_event(&mut self) {}

    /// Reports newly acknowledged and lost packets on the current path after updating its RTT.
    #[allow(unused_variables)]
    fn on_packet_feedback(&mut self, now: Instant, acked: u64, lost: u64, rtt: &RttEstimator) {}

    /// Supplies the existing RTT estimator when a controller takes over an active path.
    #[allow(unused_variables)]
    fn on_path_takeover(&mut self, rtt: &RttEstimator) {}

    /// Returns whether the next datagram fits the congestion controller's send allowance.
    fn can_send(&self, in_flight: u64, pending: u64, datagram_size: u64) -> bool {
        in_flight + pending + datagram_size <= self.window()
    }

    /// Allows a controller to choose the pacing deadline for the next datagram.
    #[allow(unused_variables)]
    fn pacing(&self, now: Instant, pending: u64, datagram_size: u64) -> Pacing {
        Pacing::Default
    }

    /// Charges the encoded size of a transmitted packet to a controller's pacer.
    #[allow(unused_variables)]
    fn on_paced_transmit(&mut self, now: Instant, bytes: u64) {}

    /// The known MTU for the current network path has been updated
    fn on_mtu_update(&mut self, new_mtu: u16);

    /// Number of ack-eliciting bytes that may be in flight
    fn window(&self) -> u64;

    /// Retrieve implementation-specific metrics used to populate connection statistics and `qlog`
    /// traces when they are enabled
    fn metrics(&self) -> ControllerMetrics {
        ControllerMetrics {
            congestion_window: self.window(),
            ssthresh: None,
            pacing_rate: None,
            bandwidth_estimate: None,
        }
    }

    /// Duplicate the controller's state
    fn clone_box(&self) -> Box<dyn Controller>;

    /// Initial congestion window
    fn initial_window(&self) -> u64;

    /// Returns Self for use in down-casting to extract implementation details
    fn into_any(self: Box<Self>) -> Box<dyn Any>;
}

/// Uniquely identifies a packet across a connection's packet number spaces.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct TrackedPacket {
    space: u8,
    number: u64,
}

impl TrackedPacket {
    pub(crate) fn new(space: SpaceId, number: u64) -> Self {
        Self {
            space: space as u8,
            number,
        }
    }
}

/// A congestion controller's pacing decision for the next datagram.
pub enum Pacing {
    /// Use the transport's window-based pacer.
    Default,
    /// The controller's pacing budget allows sending now.
    Ready,
    /// Wait for the controller's pacing budget to refill.
    WaitUntil(Instant),
}

/// Common congestion controller metrics
#[derive(Default)]
#[non_exhaustive]
pub struct ControllerMetrics {
    /// Congestion window (bytes)
    pub congestion_window: u64,
    /// Slow start threshold (bytes)
    pub ssthresh: Option<u64>,
    /// Pacing rate (bits/s)
    pub pacing_rate: Option<u64>,
    /// Estimated sustainable path bandwidth (bits/s)
    pub bandwidth_estimate: Option<u64>,
}

/// Constructs controllers on demand
pub trait ControllerFactory {
    /// Construct a fresh `Controller`
    fn build(self: Arc<Self>, now: Instant, current_mtu: u16) -> Box<dyn Controller>;
}

/// Selects a new controller for connections using the associated transport settings.
///
/// Use a separate handle per connection when negotiating controllers. Changes take effect
/// when the connection next processes network input, timers, or outgoing data.
#[derive(Clone, Default)]
pub struct ControllerSwitch(Arc<SwitchState>);

type Factory = Arc<dyn ControllerFactory + Send + Sync>;

#[derive(Default)]
struct SwitchState {
    revision: AtomicU64,
    factory: Mutex<Option<Factory>>,
}

impl ControllerSwitch {
    /// Replace the active controller with a fresh controller from `factory`.
    pub fn select(&self, factory: Factory) {
        let mut chosen = self.0.factory.lock().expect("QUIC controller selection");
        *chosen = Some(factory);
        self.0.revision.fetch_add(1, Ordering::Release);
    }

    pub(crate) fn changed(&self, revision: &mut u64) -> Option<Factory> {
        if self.0.revision.load(Ordering::Acquire) == *revision {
            return None;
        }
        let factory = self.0.factory.lock().expect("QUIC controller selection");
        *revision = self.0.revision.load(Ordering::Relaxed);
        factory.clone()
    }
}

const BASE_DATAGRAM_SIZE: u64 = 1200;
