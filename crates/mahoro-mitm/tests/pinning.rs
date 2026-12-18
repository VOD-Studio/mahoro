use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

use mahoro_mitm::cert::CertIdentity;
use mahoro_mitm::interceptor::{Interceptor, MitmEvent};
use mahoro_mitm::pinning::{
    PinningConfig, PinningEvent, PinningInterceptor, PinningTracker, is_pinning_alert,
};
use rustls::AlertDescription;

#[test]
fn classifies_strictly_three_pinning_alerts_and_records_when_auto_bypass_disabled() {
    assert!(is_pinning_alert(AlertDescription::UnknownCA));
    assert!(is_pinning_alert(AlertDescription::BadCertificate));
    assert!(is_pinning_alert(AlertDescription::CertificateUnknown));

    assert!(!is_pinning_alert(AlertDescription::HandshakeFailure));
    assert!(!is_pinning_alert(AlertDescription::ProtocolVersion));
    assert!(!is_pinning_alert(AlertDescription::CloseNotify));
    assert!(!is_pinning_alert(
        AlertDescription::BadCertificateStatusResponse
    ));

    let tracker = PinningTracker::new(PinningConfig::default());
    assert!(!tracker.auto_bypass_enabled());

    let client = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10));
    assert!(
        tracker
            .record_handshake_failure(
                Some(client),
                "api.example.com",
                AlertDescription::HandshakeFailure
            )
            .is_none()
    );
    assert!(
        tracker
            .record_handshake_failure(
                Some(client),
                "api.example.com",
                AlertDescription::ProtocolVersion
            )
            .is_none()
    );
    assert!(tracker.recent_events().is_empty());

    let alerts = [
        (AlertDescription::UnknownCA, "unknown_ca"),
        (AlertDescription::BadCertificate, "bad_certificate"),
        (AlertDescription::CertificateUnknown, "certificate_unknown"),
    ];
    for (alert, expected_name) in alerts {
        let ev = tracker
            .record_handshake_failure(Some(client), "api.example.com", alert)
            .expect("pinning alert should be recorded");
        assert_eq!(ev.alert, expected_name);
        assert_eq!(ev.client_ip, Some(client));
        assert_eq!(ev.host, "api.example.com");
        assert!(!ev.bypass_activated);
    }

    assert!(!tracker.is_bypassed(client, "api.example.com"));
    assert!(tracker.active_bypasses().is_empty());

    // Events are returned newest-first.
    let events = tracker.recent_events();
    assert_eq!(events.len(), 3);
    assert_eq!(events[0].alert, "certificate_unknown");
    assert_eq!(events[1].alert, "bad_certificate");
    assert_eq!(events[2].alert, "unknown_ca");
}

#[test]
fn auto_bypass_activates_at_threshold_and_is_scoped_to_client_and_host() {
    let tracker = PinningTracker::new(PinningConfig {
        auto_bypass: true,
        threshold: 2,
        failure_window: Duration::from_secs(60),
        bypass_ttl: Duration::from_secs(60),
        ..PinningConfig::default()
    });
    assert!(tracker.auto_bypass_enabled());

    let client_a = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1));
    let client_b = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2));

    // Single failure followed by success resets the streak.
    let ev1 = tracker
        .record_handshake_failure(
            Some(client_a),
            "pinned.example.com",
            AlertDescription::UnknownCA,
        )
        .unwrap();
    assert!(!ev1.bypass_activated);
    assert!(!tracker.is_bypassed(client_a, "pinned.example.com"));

    tracker.record_handshake_success(Some(client_a), "pinned.example.com");

    // Next single failure starts fresh at count 1.
    let ev2 = tracker
        .record_handshake_failure(
            Some(client_a),
            "pinned.example.com",
            AlertDescription::BadCertificate,
        )
        .unwrap();
    assert!(!ev2.bypass_activated);
    assert!(!tracker.is_bypassed(client_a, "pinned.example.com"));

    // Second consecutive failure hits threshold 2 and activates bypass.
    let ev3 = tracker
        .record_handshake_failure(
            Some(client_a),
            "pinned.example.com",
            AlertDescription::CertificateUnknown,
        )
        .unwrap();
    assert!(ev3.bypass_activated);
    assert!(tracker.is_bypassed(client_a, "pinned.example.com"));

    // Other client and other host remain unaffected.
    assert!(!tracker.is_bypassed(client_b, "pinned.example.com"));
    assert!(!tracker.is_bypassed(client_a, "other.example.com"));

    // Missing client IP or empty host records event but never activates a bypass.
    for _ in 0..3 {
        let ev = tracker
            .record_handshake_failure(None, "anon.example.com", AlertDescription::UnknownCA)
            .unwrap();
        assert!(!ev.bypass_activated);
        let ev_empty = tracker
            .record_handshake_failure(Some(client_b), "", AlertDescription::UnknownCA)
            .unwrap();
        assert!(!ev_empty.bypass_activated);
    }
    assert_eq!(tracker.active_bypasses().len(), 1);
    assert_eq!(tracker.active_bypasses()[0].client_ip, client_a);
    assert_eq!(tracker.active_bypasses()[0].host, "pinned.example.com");
}

#[test]
fn canonicalizes_ipv4_mapped_ipv6_and_normalizes_hostnames() {
    let tracker = PinningTracker::new(PinningConfig {
        auto_bypass: true,
        threshold: 2,
        ..PinningConfig::default()
    });

    let mapped = IpAddr::V6(Ipv6Addr::from(0xffff_c000_0201u128)); // ::ffff:192.0.2.1
    let v4 = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1));

    let ev1 = tracker
        .record_handshake_failure(
            Some(mapped),
            "API.Example.COM.",
            AlertDescription::UnknownCA,
        )
        .unwrap();
    assert_eq!(ev1.client_ip, Some(v4));
    assert_eq!(ev1.host, "api.example.com");
    assert!(!ev1.bypass_activated);

    let ev2 = tracker
        .record_handshake_failure(Some(v4), "  api.example.com  ", AlertDescription::UnknownCA)
        .unwrap();
    assert!(ev2.bypass_activated);

    assert!(tracker.is_bypassed(mapped, "api.example.com"));
    assert!(tracker.is_bypassed(v4, "API.EXAMPLE.COM."));

    // IP literal host normalization with brackets.
    tracker.record_handshake_failure(
        Some(v4),
        "[::ffff:198.51.100.7]",
        AlertDescription::UnknownCA,
    );
    tracker.record_handshake_failure(Some(v4), "198.51.100.7", AlertDescription::UnknownCA);
    assert!(tracker.is_bypassed(v4, "198.51.100.7"));
}

#[test]
fn ttl_and_failure_window_expiration_work_on_monotonic_clock() {
    let tracker = PinningTracker::new(PinningConfig {
        auto_bypass: true,
        threshold: 2,
        failure_window: Duration::from_millis(60),
        bypass_ttl: Duration::from_millis(60),
        ..PinningConfig::default()
    });
    let client = IpAddr::V4(Ipv4Addr::new(10, 1, 1, 1));

    // Failure window expiry resets count.
    tracker.record_handshake_failure(
        Some(client),
        "slow.example.com",
        AlertDescription::UnknownCA,
    );
    thread::sleep(Duration::from_millis(80));
    let ev = tracker
        .record_handshake_failure(
            Some(client),
            "slow.example.com",
            AlertDescription::UnknownCA,
        )
        .unwrap();
    assert!(
        !ev.bypass_activated,
        "streak should reset outside failure_window"
    );

    // Immediate second failure triggers bypass.
    let ev = tracker
        .record_handshake_failure(
            Some(client),
            "slow.example.com",
            AlertDescription::UnknownCA,
        )
        .unwrap();
    assert!(ev.bypass_activated);
    assert!(tracker.is_bypassed(client, "slow.example.com"));
    assert_eq!(tracker.active_bypasses().len(), 1);

    // Wait for TTL expiration.
    thread::sleep(Duration::from_millis(80));
    assert!(!tracker.is_bypassed(client, "slow.example.com"));
    assert!(tracker.active_bypasses().is_empty());
}

#[test]
fn enforces_bounds_on_events_bypasses_and_failure_keys() {
    let tracker = PinningTracker::new(PinningConfig {
        auto_bypass: true,
        threshold: 1,
        max_events: 3,
        max_bypasses: 2,
        max_failure_keys: 2,
        bypass_ttl: Duration::from_secs(60),
        ..PinningConfig::default()
    });
    let client = IpAddr::V4(Ipv4Addr::new(10, 2, 0, 1));

    for i in 0..5 {
        let host = format!("host-{i}.example.com");
        tracker.record_handshake_failure(Some(client), &host, AlertDescription::UnknownCA);
        thread::sleep(Duration::from_millis(5));
    }

    let events = tracker.recent_events();
    assert_eq!(events.len(), 3);
    assert_eq!(events[0].host, "host-4.example.com");
    assert_eq!(events[1].host, "host-3.example.com");
    assert_eq!(events[2].host, "host-2.example.com");

    // Earliest-expiring bypasses were evicted, keeping host-3 and host-4.
    let bypasses = tracker.active_bypasses();
    assert_eq!(bypasses.len(), 2);
    assert!(tracker.is_bypassed(client, "host-3.example.com"));
    assert!(tracker.is_bypassed(client, "host-4.example.com"));
    assert!(!tracker.is_bypassed(client, "host-0.example.com"));

    // Verify failure key bound: threshold=2 with max_failure_keys=2 evicts oldest streak.
    let bounded_failures = PinningTracker::new(PinningConfig {
        auto_bypass: true,
        threshold: 2,
        max_failure_keys: 2,
        ..PinningConfig::default()
    });
    bounded_failures.record_handshake_failure(
        Some(client),
        "a.example.com",
        AlertDescription::UnknownCA,
    );
    thread::sleep(Duration::from_millis(5));
    bounded_failures.record_handshake_failure(
        Some(client),
        "b.example.com",
        AlertDescription::UnknownCA,
    );
    thread::sleep(Duration::from_millis(5));
    bounded_failures.record_handshake_failure(
        Some(client),
        "c.example.com",
        AlertDescription::UnknownCA,
    );
    // "a" was evicted, so a single alert on "a" should not trigger bypass.
    let ev = bounded_failures
        .record_handshake_failure(Some(client), "a.example.com", AlertDescription::UnknownCA)
        .unwrap();
    assert!(!ev.bypass_activated);
    // "c" is still tracked, so a second alert on "c" triggers bypass.
    let ev = bounded_failures
        .record_handshake_failure(Some(client), "c.example.com", AlertDescription::UnknownCA)
        .unwrap();
    assert!(ev.bypass_activated);
}

#[test]
fn clear_bypasses_and_clear_all_behave_as_documented() {
    let tracker = PinningTracker::new(PinningConfig {
        auto_bypass: true,
        threshold: 1,
        ..PinningConfig::default()
    });
    let client = IpAddr::V4(Ipv4Addr::new(10, 3, 0, 1));
    tracker.record_handshake_failure(
        Some(client),
        "clear.example.com",
        AlertDescription::UnknownCA,
    );
    assert!(tracker.is_bypassed(client, "clear.example.com"));
    assert_eq!(tracker.recent_events().len(), 1);

    tracker.clear_bypasses();
    assert!(!tracker.is_bypassed(client, "clear.example.com"));
    assert!(tracker.active_bypasses().is_empty());
    assert_eq!(tracker.recent_events().len(), 1);

    tracker.clear_all();
    assert!(tracker.recent_events().is_empty());
}

struct CountingInterceptor {
    events: AtomicUsize,
}

impl Interceptor for CountingInterceptor {
    fn on_event(&self, _event: MitmEvent) {
        self.events.fetch_add(1, Ordering::Relaxed);
    }
}

#[test]
fn pinning_interceptor_records_events_invokes_callback_and_forwards_to_inner() {
    let tracker = Arc::new(PinningTracker::new(PinningConfig {
        auto_bypass: true,
        threshold: 2,
        ..PinningConfig::default()
    }));
    let inner = Arc::new(CountingInterceptor {
        events: AtomicUsize::new(0),
    });
    let logged: Arc<Mutex<Vec<PinningEvent>>> = Arc::new(Mutex::new(Vec::new()));
    let logged_clone = Arc::clone(&logged);

    let interceptor = PinningInterceptor::new(inner.clone(), Arc::clone(&tracker))
        .with_callback(move |ev| logged_clone.lock().unwrap().push(ev.clone()));

    let addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 9, 0, 1)), 54321);
    let identity = CertIdentity::dns("app.example.com");

    // Non-pinning alert is forwarded but not logged as pinning.
    interceptor.on_event(MitmEvent::HandshakeFailed {
        connection_id: 1,
        client_addr: Some(addr),
        identity: Some(identity.clone()),
        alert: Some(AlertDescription::HandshakeFailure),
        error: "handshake failed".to_owned(),
    });
    // First pinning alert.
    interceptor.on_event(MitmEvent::HandshakeFailed {
        connection_id: 2,
        client_addr: Some(addr),
        identity: Some(identity.clone()),
        alert: Some(AlertDescription::UnknownCA),
        error: "unknown ca".to_owned(),
    });
    // Success resets streak.
    interceptor.on_event(MitmEvent::HandshakeSucceeded {
        connection_id: 3,
        client_addr: Some(addr),
        identity: identity.clone(),
        alpn: Some(b"http/1.1".to_vec()),
    });
    // Two consecutive pinning alerts activate bypass.
    interceptor.on_event(MitmEvent::HandshakeFailed {
        connection_id: 4,
        client_addr: Some(addr),
        identity: Some(identity.clone()),
        alert: Some(AlertDescription::BadCertificate),
        error: "bad cert".to_owned(),
    });
    interceptor.on_event(MitmEvent::HandshakeFailed {
        connection_id: 5,
        client_addr: Some(addr),
        identity: Some(identity),
        alert: Some(AlertDescription::CertificateUnknown),
        error: "cert unknown".to_owned(),
    });

    assert_eq!(inner.events.load(Ordering::Relaxed), 5);
    assert!(tracker.is_bypassed(addr.ip(), "app.example.com"));
    let captured = logged.lock().unwrap();
    assert_eq!(captured.len(), 3);
    assert!(!captured[0].bypass_activated);
    assert!(!captured[1].bypass_activated);
    assert!(captured[2].bypass_activated);
}
