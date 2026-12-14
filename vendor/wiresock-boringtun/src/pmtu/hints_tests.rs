use super::HintRejectionReason::*;
use super::IdentityLimit::*;
use super::*;

const NOW: u64 = 200050;
const SENT: u64 = 200000;
const WINDOW_MS: u64 = 16000;
const PREFIX: &[u8; 64] = b"SHAPED-PREFIX-TEST-ONLY-SHAPED-PREFIX-TEST-ONLY-SHAPED-PREFIX-TE";
const E1: [u8; 32] = [
    4, 0, 0, 0, 0x44, 0x33, 0x22, 0x11, 10, 0, 0, 0, 0, 0, 0, 0, 0x06, 0xf5, 0xab, 0xf9, 0x52,
    0x52, 0x8e, 0x69, 0x60, 0xae, 0x04, 0x2a, 0xf7, 0xed, 0x37, 0xf7,
];
const E2: [u8; 32] = [
    4, 0, 0, 0, 0x44, 0x33, 0x22, 0x11, 11, 0, 0, 0, 0, 0, 0, 0, 0xf2, 0xb3, 0x20, 0xcf, 0x7a,
    0x85, 0xa4, 0x8b, 0x1f, 0x8c, 0xe6, 0xcb, 0x6b, 0x7e, 0x0e, 0xe0,
];
const E_NEW: [u8; 32] = [
    4, 0, 0, 0, 0x44, 0x33, 0x22, 0x11, 20, 0, 0, 0, 0, 0, 0, 0, 0x00, 0x19, 0x04, 0xef, 0xc3,
    0xbd, 0xcc, 0xb5, 0x58, 0x75, 0x39, 0xcb, 0xd9, 0x1c, 0xcc, 0xd2,
];
fn u(size: u32) -> UdpPayloadBytes {
    UdpPayloadBytes::new(size).unwrap()
}
fn endpoint() -> SocketAddr {
    "192.0.2.1:51820".parse().unwrap()
}
fn flow() -> HintFlow {
    HintFlow {
        active: true,
        hints_enabled: true,
        family: Family::Ipv4,
        path: 1,
        shared_socket: false,
        socket: 1,
        endpoint: Some(endpoint()),
        ip_headers: 20,
        operational: Some(u(1400)),
        floor: u(548),
        window_ms: WINDOW_MS,
    }
}
fn report(quote: &[u8]) -> HintReport<'_> {
    HintReport {
        socket: 1,
        destination: endpoint(),
        message_too_large: true,
        origin: HintOrigin::Icmp,
        icmp_type: 3,
        icmp_code: 4,
        mtu: Some(1300),
        received_at: MonotonicMillis(NOW),
        quote,
    }
}
fn datagram(window: [u8; 32], shaped: bool) -> Vec<u8> {
    let mut bytes = vec![0; 1400];
    let offset = if shaped {
        bytes[..64].copy_from_slice(PREFIX);
        64
    } else {
        0
    };
    bytes[offset..offset + 32].copy_from_slice(&window);
    bytes
}
fn record(state: &mut HintState, datagram: &[u8], w: u16, handle: u64, class: SentClass) {
    assert!(state.record_sent(
        SentDatagram {
            handle: SendHandle(handle),
            class,
            transport_data: true,
            accepted_bytes: datagram.len() as u32,
            payload: datagram,
            prefix_len: w,
            binding: Binding {
                peer: 1,
                path: 1,
                profile: if handle > 1 { 2 } else { 1 },
                session: 1,
                evidence: 1
            },
            socket: 1,
            endpoint: endpoint(),
            sent_at: MonotonicMillis(SENT),
        },
        flow()
    ));
}
fn plain() -> (HintState, Vec<u8>) {
    let mut state = HintState::default();
    let packet = datagram(E1, false);
    record(&mut state, &packet, 0, 1, SentClass::Initiated);
    (state, packet)
}
fn ingest(state: &mut HintState, quote: &[u8]) -> HintOutcome {
    state.ingest(MonotonicMillis(NOW), flow(), report(quote))
}
fn reject(outcome: HintOutcome, reason: HintRejectionReason) {
    assert_eq!(outcome, HintOutcome::Rejected(HintRejection { reason }));
}
fn matched(outcome: HintOutcome, handle: u64) -> MatchedHint {
    let HintOutcome::Validated(h) = outcome else {
        panic!("{:?}", outcome)
    };
    assert_eq!(h.value(), u(1272));
    let HintGrade::Matched(m) = h.grade() else {
        panic!("{:?}", h)
    };
    assert_eq!(m.handle, SendHandle(handle));
    assert_eq!(m.size, u(1400));
    m
}
fn limited(outcome: HintOutcome, kind: IdentityLimit) {
    let HintOutcome::Validated(h) = outcome else {
        panic!("{:?}", outcome)
    };
    assert_eq!(h.value(), u(1272));
    assert_eq!(h.grade(), HintGrade::FlowOnly(kind));
}
#[test]
fn hint_hv1_matched() {
    let (mut state, packet) = plain();
    let m = matched(ingest(&mut state, &packet[..64]), 1);
    assert_eq!(m.sent_at, MonotonicMillis(SENT));
    assert_eq!(
        state.observation(MonotonicMillis(NOW)).unwrap().value,
        u(1272)
    );
}
#[test]
fn hint_hv2_short_quote_flow_only() {
    let (mut state, _) = plain();
    limited(ingest(&mut state, &[]), Short);
    assert!(!state.entries[0].unwrap().consumed);
}
#[test]
fn hint_hv3_long_nonmatching_rejected() {
    let (mut state, _) = plain();
    reject(ingest(&mut state, &[0; 64]), NonmatchingQuote);
}
#[test]
fn hint_hv4_stale_after_path_change() {
    let (mut state, packet) = plain();
    let current = HintFlow { path: 2, ..flow() };
    reject(
        state.ingest(MonotonicMillis(NOW), current, report(&packet[..64])),
        NonmatchingQuote,
    );
    limited(
        state.ingest(MonotonicMillis(NOW), current, report(&[])),
        Short,
    );
    reject(
        state.ingest(
            MonotonicMillis(NOW),
            HintFlow {
                socket: 2,
                ..current
            },
            report(&[]),
        ),
        StaleSocket,
    );
}
#[test]
fn hint_hv5_reused_endpoint_new_socket() {
    let (mut state, packet) = plain();
    let current = HintFlow {
        path: 2,
        socket: 2,
        ..flow()
    };
    reject(
        state.ingest(MonotonicMillis(NOW), current, report(&packet[..64])),
        NonmatchingQuote,
    );
    limited(
        state.ingest(
            MonotonicMillis(NOW),
            current,
            HintReport {
                socket: 2,
                ..report(&[])
            },
        ),
        Short,
    );
}
#[test]
fn hint_hv6_wrong_flow() {
    let (mut state, packet) = plain();
    for quote in [&packet[..64], &[]] {
        reject(
            state.ingest(
                MonotonicMillis(NOW),
                flow(),
                HintReport {
                    destination: "192.0.2.1:51821".parse().unwrap(),
                    ..report(quote)
                },
            ),
            WrongFlow,
        );
    }
}
#[test]
fn hint_hv7_impossible_age() {
    let (mut state, packet) = plain();
    for at in [SENT - 1, NOW + 1] {
        reject(
            state.ingest(
                MonotonicMillis(NOW),
                flow(),
                HintReport {
                    received_at: MonotonicMillis(at),
                    ..report(&packet[..64])
                },
            ),
            ImpossibleAge,
        );
    }
}
fn shared_socket(enabled: bool, reason: HintRejectionReason) {
    let (mut state, packet) = plain();
    reject(
        state.ingest(
            MonotonicMillis(NOW),
            HintFlow {
                shared_socket: true,
                hints_enabled: enabled,
                ..flow()
            },
            report(&packet[..64]),
        ),
        reason,
    );
    assert_eq!(state.counters().ignored(reason), 1);
    assert_eq!(state.counters().ignored_total(), 1);
    assert_eq!(state.counters().applied(), 0);
    assert_eq!(state.observation(MonotonicMillis(NOW)), None);
    assert!(!state.entries[0].unwrap().consumed);
}
#[test]
fn hint_hv8_shared_socket_rejected() {
    shared_socket(true, SharedSocket);
}
#[test]
fn hint_hv8b_hints_disabled_precedes_shared_socket() {
    shared_socket(false, HintsDisabled);
}
fn ipv6_rejection(mtu: u32) {
    let mut state = HintState::default();
    reject(
        state.ingest(
            MonotonicMillis(NOW),
            HintFlow {
                family: Family::Ipv6,
                ip_headers: 40,
                ..flow()
            },
            HintReport {
                origin: HintOrigin::Icmp6,
                icmp_type: 2,
                icmp_code: 0,
                mtu: Some(mtu),
                ..report(&[])
            },
        ),
        UnqualifiedFamily,
    );
}
#[test]
fn hint_hv9_ipv6_mtu_below_1280() {
    ipv6_rejection(1200);
}
#[test]
fn hint_hv10_not_smaller() {
    let (mut state, packet) = plain();
    for quote in [&packet[..64], &[]] {
        reject(
            state.ingest(
                MonotonicMillis(NOW),
                flow(),
                HintReport {
                    mtu: Some(1500),
                    ..report(quote)
                },
            ),
            NotSmaller,
        );
    }
}
#[test]
fn hint_hv11_local_origin() {
    let (mut state, _) = plain();
    reject(
        state.ingest(
            MonotonicMillis(NOW),
            flow(),
            HintReport {
                origin: HintOrigin::Local,
                icmp_type: 0,
                icmp_code: 0,
                mtu: Some(1500),
                ..report(&[])
            },
        ),
        LocalOrigin,
    );
}
#[test]
fn hint_hv12_duplicate() {
    let (mut state, packet) = plain();
    matched(ingest(&mut state, &packet[..64]), 1);
    reject(ingest(&mut state, &packet[..64]), Duplicate);
    assert_eq!(state.counters().applied(), 1);
}
#[test]
fn hint_hv13_removed_entry_nonmatching() {
    let (mut state, packet) = plain();
    matched(ingest(&mut state, &packet[..64]), 1);
    record(&mut state, &datagram(E2, false), 0, 2, SentClass::Initiated);
    reject(ingest(&mut state, &packet[..64]), NonmatchingQuote);
}
fn shaped() -> (HintState, Vec<u8>) {
    let mut state = HintState::default();
    let packet = datagram(E1, true);
    record(&mut state, &packet, 64, 1, SentClass::Initiated);
    (state, packet)
}
#[test]
fn hint_hv14_shaped_prefix_insufficient() {
    let (mut state, packet) = shaped();
    limited(ingest(&mut state, &packet[..64]), Insufficient);
    assert!(!state.entries[0].unwrap().consumed);
}
#[test]
fn hint_hv15_window_covered_matched() {
    let (mut state, packet) = shaped();
    matched(ingest(&mut state, &packet[..96]), 1);
}
#[test]
fn hint_hv16_shared_prefix_selects_e2() {
    let (mut state, _) = shaped();
    let second = datagram(E2, true);
    record(&mut state, &second, 64, 2, SentClass::Ordinary);
    matched(ingest(&mut state, &second[..96]), 2);
    assert!(!state.entries[0].unwrap().consumed);
    assert!(state.entries[1].unwrap().consumed);
}
#[test]
fn hint_hv17_guessed_window_nonmatching() {
    let (mut state, _) = shaped();
    record(&mut state, &datagram(E2, true), 64, 2, SentClass::Ordinary);
    reject(
        ingest(&mut state, &datagram([0; 32], true)[..96]),
        NonmatchingQuote,
    );
}
#[test]
fn hint_hv18_equal_windows_ambiguous_no_consume() {
    let (mut state, original) = shaped();
    record(&mut state, &original, 64, 2, SentClass::Response);
    limited(ingest(&mut state, &original[..96]), Ambiguous);
    assert!(state.entries.iter().flatten().all(|e| !e.consumed));
}
#[test]
fn hint_hv19_quote_w_plus_31_insufficient() {
    let (mut state, packet) = shaped();
    limited(ingest(&mut state, &packet[..95]), Insufficient);
}
#[test]
fn hint_hv20_profile_change_keeps_send_time_w() {
    let (mut state, original) = shaped();
    record(
        &mut state,
        &datagram(E_NEW, false),
        0,
        2,
        SentClass::Ordinary,
    );
    limited(ingest(&mut state, &original[..80]), Insufficient);
    assert_eq!(
        matched(ingest(&mut state, &original[..96]), 1)
            .binding
            .profile,
        1
    );
}
#[test]
fn hint_hv21_ipv6_unqualified_family() {
    ipv6_rejection(1300);
}
#[test]
fn hint_eval_order_identity_before_flow() {
    let (mut state, packet) = plain();
    let other = HintReport {
        socket: 2,
        destination: "192.0.2.7:1".parse().unwrap(),
        ..report(&packet[..64])
    };
    reject(
        state.ingest(MonotonicMillis(NOW), flow(), other),
        StaleSocket,
    );
    reject(
        state.ingest(
            MonotonicMillis(NOW),
            flow(),
            HintReport {
                quote: &[0; 64],
                ..other
            },
        ),
        NonmatchingQuote,
    );
    matched(ingest(&mut state, &packet[..64]), 1);
    reject(state.ingest(MonotonicMillis(NOW), flow(), other), Duplicate);
}
#[test]
fn hint_dispatch_by_handle_identity() {
    let (mut state, _) = shaped();
    let second = datagram(E2, true);
    record(&mut state, &second, 64, 22, SentClass::Ordinary);
    let m = matched(ingest(&mut state, &second[..96]), 22);
    assert_eq!(
        (m.binding.path, m.binding.profile, m.binding.session),
        (1, 2, 1)
    );
}
#[test]
fn hint_ring_records_at_sent_only() {
    let payload = datagram(E1, false);
    let mut state = HintState::default();
    let sent = SentDatagram {
        transport_data: true,
        accepted_bytes: 0,
        payload: &payload,
        prefix_len: 0,
        class: SentClass::Initiated,
        handle: SendHandle(1),
        endpoint: endpoint(),
        sent_at: MonotonicMillis(SENT),
        socket: 1,
        binding: Binding {
            peer: 1,
            path: 1,
            profile: 1,
            session: 1,
            evidence: 1,
        },
    };
    for accepted_bytes in [0, 1399, 1401] {
        assert!(!state.record_sent(
            SentDatagram {
                accepted_bytes,
                ..sent
            },
            flow()
        ));
        assert!(state.entries.iter().all(Option::is_none));
    }
    assert!(state.record_sent(
        SentDatagram {
            accepted_bytes: 1400,
            ..sent
        },
        flow()
    ));
    assert_eq!(state.entries[0].unwrap().facts.handle, SendHandle(1));
}
#[test]
fn hint_ring_transport_data_only() {
    let payload = datagram(E1, false);
    let mut state = HintState::default();
    assert!(!state.record_sent(
        SentDatagram {
            transport_data: false,
            accepted_bytes: 1400,
            payload: &payload,
            prefix_len: 0,
            class: SentClass::Initiated,
            handle: SendHandle(1),
            endpoint: endpoint(),
            sent_at: MonotonicMillis(SENT),
            socket: 1,
            binding: Binding {
                peer: 1,
                path: 1,
                profile: 1,
                session: 1,
                evidence: 1
            },
        },
        flow()
    ));
    reject(ingest(&mut state, &payload[..64]), NonmatchingQuote);
}
#[test]
fn hint_ring_window_is_header_plus_16_ciphertext() {
    let (state, packet) = shaped();
    let win = state.entries[0].unwrap().correlation;
    assert_eq!(&win.bytes[..16], &packet[64..80]);
    assert_eq!(&win.bytes[16..], &packet[80..96]);
}
#[test]
fn hint_ring_storage_34_bytes_per_entry() {
    assert_eq!(std::mem::size_of::<Correlation>(), 34);
    assert_eq!(HintState::default().entries.len(), 4);
}
#[test]
fn hint_ring_expires_at_t_start() {
    for (age, live) in [(15999, true), (16000, false)] {
        let (mut state, packet) = plain();
        let outcome = state.ingest(MonotonicMillis(SENT + age), flow(), report(&packet[..64]));
        if live {
            matched(outcome, 1);
        } else {
            reject(outcome, NonmatchingQuote);
        }
    }
}
#[test]
fn hint_ring_cleared_on_path_change() {
    let (mut state, packet) = plain();
    matched(ingest(&mut state, &packet[..64]), 1);
    state.path_changed(2);
    assert!(state.entries.iter().all(Option::is_none));
    assert_eq!(state.observation(MonotonicMillis(NOW)), None);
    reject(
        state.ingest(
            MonotonicMillis(NOW),
            HintFlow { path: 2, ..flow() },
            report(&packet[..64]),
        ),
        NonmatchingQuote,
    );
}
#[test]
fn hint_ring_entry_consumed_once() {
    let (mut state, packet) = plain();
    matched(ingest(&mut state, &packet[..64]), 1);
    reject(ingest(&mut state, &packet[..64]), Duplicate);
    assert_eq!(state.counters().applied(), 1);
    assert_eq!(state.counters().ignored(Duplicate), 1);
}
#[test]
fn hint_ring_retired_request_never_matches() {
    let (mut state, packet) = plain();
    assert_eq!(state.entries[0].unwrap().facts.handle, SendHandle(1));
    record(&mut state, &datagram(E2, false), 0, 2, SentClass::Initiated);
    assert_eq!(state.entries[0].unwrap().facts.handle, SendHandle(2));
    assert!(state.entries[1..].iter().all(Option::is_none));
    reject(ingest(&mut state, &packet[..64]), NonmatchingQuote);
}
#[test]
fn hint_counters_owned_by_hint_state() {
    let (mut state, packet) = plain();
    limited(ingest(&mut state, &[]), Short);
    matched(ingest(&mut state, &packet[..64]), 1);
    reject(ingest(&mut state, &packet[..64]), Duplicate);
    let counters = state.counters();
    assert_eq!(counters.applied(), 2);
    assert_eq!(counters.ignored_total(), 1);
    assert_eq!(counters.ignored(Duplicate), 1);
    assert_eq!(counters.identity(Short), 1);
    let other = HintState::default();
    assert_eq!(other.counters().applied(), 0);
}
#[test]
fn hint_counters_saturate_u32_export() {
    let (mut state, _) = plain();
    state.counters.applied = u64::MAX;
    state.counters.ignored[Inactive as usize] = u64::MAX;
    limited(ingest(&mut state, &[]), Short);
    reject(
        state.ingest(
            MonotonicMillis(NOW),
            HintFlow {
                active: false,
                ..flow()
            },
            report(&[]),
        ),
        Inactive,
    );
    assert_eq!(state.counters().applied(), u64::MAX);
    assert_eq!(state.counters().applied_u32(), u32::MAX);
    assert_eq!(state.counters().ignored_total_u32(), u32::MAX);
}
#[test]
fn hint_eval_order_single_reason() {
    let current = flow();
    let mut state = HintState::default();
    let disabled = HintFlow {
        hints_enabled: false,
        shared_socket: true,
        ..current
    };
    let malformed = HintReport {
        message_too_large: false,
        origin: HintOrigin::Local,
        mtu: None,
        received_at: MonotonicMillis(NOW + 1),
        ..report(&[0; 32])
    };
    let icmp = HintReport {
        origin: HintOrigin::Icmp,
        ..malformed
    };
    for (flow, report, reason) in [
        (
            HintFlow {
                active: false,
                ..disabled
            },
            malformed,
            Inactive,
        ),
        (disabled, malformed, HintsDisabled),
        (
            HintFlow {
                hints_enabled: true,
                ..disabled
            },
            malformed,
            SharedSocket,
        ),
        (
            HintFlow {
                family: Family::Ipv6,
                ..current
            },
            malformed,
            UnqualifiedFamily,
        ),
        (current, malformed, OtherErrno),
        (
            current,
            HintReport {
                message_too_large: true,
                ..malformed
            },
            LocalOrigin,
        ),
        (
            current,
            HintReport {
                message_too_large: true,
                ..icmp
            },
            NoMtu,
        ),
        (
            current,
            HintReport {
                mtu: Some(67),
                message_too_large: true,
                ..icmp
            },
            MtuInvalid,
        ),
        (
            current,
            HintReport {
                received_at: MonotonicMillis(NOW + 1),
                ..report(&[])
            },
            ImpossibleAge,
        ),
        (
            current,
            HintReport {
                received_at: MonotonicMillis(NOW - WINDOW_MS - 1),
                ..report(&[])
            },
            TooOld,
        ),
        (current, report(&[0; 32]), NonmatchingQuote),
        (
            current,
            HintReport {
                socket: 2,
                ..report(&[])
            },
            StaleSocket,
        ),
        (
            current,
            HintReport {
                destination: "192.0.2.2:1".parse().unwrap(),
                ..report(&[])
            },
            WrongFlow,
        ),
        (
            HintFlow {
                endpoint: None,
                ..current
            },
            report(&[]),
            EndpointUnknown,
        ),
        (
            current,
            HintReport {
                mtu: Some(1428),
                ..report(&[])
            },
            NotSmaller,
        ),
    ] {
        let previous = state.counters().ignored_total();
        reject(state.ingest(MonotonicMillis(NOW), flow, report), reason);
        assert_eq!(state.counters().ignored_total(), previous + 1);
        assert_eq!(state.counters().ignored(reason), 1);
        assert_eq!(state.counters().applied(), 0);
        assert_eq!(state.observation(MonotonicMillis(NOW)), None);
    }
}

#[test]
fn hint_rejection_never_reaches_controller() {
    use crate::pmtu::{Actions, Config, Controller, Policy};
    let mut controller = Controller::new(
        Config {
            policy: Policy::Preferred,
            ..Config::default()
        },
        [1; 16],
    )
    .unwrap();
    let before = controller.status();
    let (outcome, actions) = controller.ingest_hint(MonotonicMillis(NOW), flow(), report(&[0; 64]));
    reject(outcome.unwrap(), NonmatchingQuote);
    assert_eq!(actions, Actions::default());
    assert_eq!(controller.status(), before);
    assert_eq!(controller.hint_counters().applied(), 0);
    assert_eq!(controller.hint_counters().ignored(NonmatchingQuote), 1);
}
