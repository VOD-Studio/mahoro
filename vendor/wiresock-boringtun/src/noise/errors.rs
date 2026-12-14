// Copyright (c) 2019 Cloudflare, Inc. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause

/// The C and JNI layers report an error by its discriminant (`size = e as _`),
/// so every value is spelled out and none may change; a new variant takes the
/// next unused number.
#[derive(Debug)]
pub enum WireGuardError {
    DestinationBufferTooSmall = 0,
    IncorrectPacketLength = 1,
    UnexpectedPacket = 2,
    WrongPacketType = 3,
    WrongIndex = 4,
    WrongKey = 5,
    InvalidTai64nTimestamp = 6,
    WrongTai64nTimestamp = 7,
    InvalidMac = 8,
    InvalidAeadTag = 9,
    InvalidCounter = 10,
    DuplicateCounter = 11,
    InvalidPacket = 12,
    NoCurrentSession = 13,
    LockFailed = 14,
    ConnectionExpired = 15,
    UnderLoad = 16,
    /// A new application packet was refused because the queue of packets
    /// waiting for a handshake is full; the packet was not accepted.
    PacketQueueFull = 17,
    /// The datagram this operation must produce is larger than the finite
    /// output budget the `wireguard_*_ex` caller gave it (`max_*_output` in
    /// `wireguard_packet_info`). Checked before the producer consumes
    /// anything; reported in preference to `DestinationBufferTooSmall` when
    /// both apply. The operation ran: earlier facts of the call stand.
    OutputBudgetExceeded = 18,
    /// A `wireguard_*_ex` call's `wireguard_packet_info` was refused before the
    /// operation ran: nothing was read beyond what the check needed, nothing
    /// was written, and the tunnel was not touched.
    InvalidPacketInfo = 19,
    /// A DPLPMTUD owning context (`wireguard_pmtu_v1`) is attached to this
    /// tunnel, so the legacy call was refused before it ran: no input was
    /// consumed, and no nonce, replay state, operation sequence, queue, timer
    /// or key moved; a `wireguard_packet_info` passed with it was not
    /// written. Drive the tunnel through the owning API, or destroy the
    /// context first.
    PmtuApiRequired = 20,
}
