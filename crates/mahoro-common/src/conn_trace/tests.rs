use std::sync::Arc;
use std::time::Duration;

use super::*;

fn test_init(id: &str, host: &str) -> FlowMetadataInit {
    FlowMetadataInit {
        id: id.to_owned(),
        network: "tcp".to_owned(),
        inbound_type: "Socks5".to_owned(),
        inbound_name: String::new(),
        source: Some("127.0.0.1:50000".parse().unwrap()),
        host: host.to_owned(),
        dst_ip: None,
        dst_port: 443,
    }
}

#[test]
fn disabled_by_default_and_never_invokes_builder_closure() {
    let store = ConnectionTraceStore::new_arc();
    assert!(!store.is_enabled());
    assert!(!is_active());

    let mut called = false;
    let guard = store.begin_flow(|| {
        called = true;
        test_init("flow-1", "example.test")
    });
    assert!(guard.is_none());
    assert!(!called);

    let mut stage_called = false;
    record_with(|| {
        stage_called = true;
        TraceStage::FirstReply { bytes: 1 }
    });
    assert!(!stage_called);
    assert_eq!(store.state().retained_flows, 0);
    assert_eq!(store.state().total_bytes, 0);
}

#[test]
fn per_flow_caps_record_omissions_and_preserve_terminal_outcome() {
    let store = Arc::new(ConnectionTraceStore::new(ConnectionTraceConfig {
        enable: true,
        max_events_per_flow: 2,
        max_bytes_per_flow: 4096,
        max_flows: 8,
        max_total_bytes: 64 * 1024,
        retention_ttl: Duration::from_secs(60),
        max_active_lifetime: Duration::from_secs(60),
    }));
    let guard = store
        .begin_flow(|| test_init("flow-cap", "example.test"))
        .unwrap();
    for idx in 0..5 {
        guard.record(TraceStage::DialAttempt {
            attempt: idx + 1,
            adapter: "PROXY".to_owned(),
            network: "tcp",
            outcome: "error",
            duration_us: 100,
            chain: Vec::new(),
            remote_dst: None,
            error: Some("connection refused".to_owned()),
        });
    }
    guard.finish(
        FlowStatus::Failed,
        "dial_failed",
        Some("all attempts failed"),
        0,
        0,
    );

    let snap = store.get("flow-cap").unwrap();
    assert_eq!(snap.events.len(), 2);
    assert_eq!(snap.omitted_events, 3);
    assert!(snap.omitted_bytes > 0);
    assert!(snap.truncated);
    let terminal = snap.terminal.expect("terminal outcome must be preserved");
    assert_eq!(terminal.status, FlowStatus::Failed);
    assert_eq!(terminal.reason, "dial_failed");
    assert_eq!(terminal.error.as_deref(), Some("all attempts failed"));
}

#[test]
fn per_flow_byte_cap_omits_large_events_and_keeps_terminal() {
    let store = Arc::new(ConnectionTraceStore::new(ConnectionTraceConfig {
        enable: true,
        max_events_per_flow: 64,
        max_bytes_per_flow: 200,
        max_flows: 8,
        max_total_bytes: 64 * 1024,
        retention_ttl: Duration::from_secs(60),
        max_active_lifetime: Duration::from_secs(60),
    }));
    let guard = store
        .begin_flow(|| test_init("flow-byte-cap", "example.test"))
        .unwrap();
    for i in 0..6 {
        guard.record(TraceStage::RuleMatch {
            mode: "rule",
            rule_index: Some(i),
            sub_rule: None,
            rule_type: Some("DOMAIN-SUFFIX".to_owned()),
            rule_payload: Some("very-long-domain-name.example.test".to_owned()),
            target: "PROXY".to_owned(),
            action: "pass",
        });
    }
    guard.finish(FlowStatus::Closed, "eof", None, 10, 20);
    let snap = store.get("flow-byte-cap").unwrap();
    assert!(snap.truncated);
    assert!(snap.omitted_events > 0);
    assert!(snap.omitted_bytes > 0);
    assert_eq!(snap.terminal.as_ref().unwrap().reason, "eof");
    assert_eq!(snap.terminal.as_ref().unwrap().download_bytes, 20);
}

#[test]
fn eviction_ttl_expiry_and_reload_cleanup_reclaim_bytes() {
    let store = Arc::new(ConnectionTraceStore::new(ConnectionTraceConfig {
        enable: true,
        max_events_per_flow: 16,
        max_bytes_per_flow: 4096,
        max_flows: 2,
        max_total_bytes: 64 * 1024,
        retention_ttl: Duration::from_millis(25),
        max_active_lifetime: Duration::from_secs(60),
    }));

    let g1 = store.begin_flow(|| test_init("f1", "a.test")).unwrap();
    g1.finish(FlowStatus::Closed, "eof", None, 0, 0);
    let g2 = store.begin_flow(|| test_init("f2", "b.test")).unwrap();
    let g3 = store.begin_flow(|| test_init("f3", "c.test")).unwrap();

    // f1 (completed) is evicted first when f3 arrives under max_flows=2.
    assert!(store.get("f1").is_none());
    assert!(store.get("f2").is_some());
    assert!(store.get("f3").is_some());
    assert_eq!(store.state().evicted_flows, 1);

    // Close f2 and wait for TTL expiry.
    g2.finish(FlowStatus::Failed, "dial_failed", Some("refused"), 0, 0);
    std::thread::sleep(Duration::from_millis(40));
    assert!(store.prune_expired() >= 1);
    assert!(store.get("f2").is_none());
    assert!(store.get("f3").is_some());

    // Reload clears everything and invalidates stale active guard g3.
    store.reconfigure_on_reload(ConnectionTraceConfig::default());
    assert!(!store.is_enabled());
    assert_eq!(store.state().retained_flows, 0);
    assert_eq!(store.state().total_bytes, 0);
    assert_eq!(store.state().active_flows, 0);

    // Pre-reload guard finishing after reload must NOT re-insert or mutate post-reload state.
    g3.record(TraceStage::FirstReply { bytes: 64 });
    g3.finish(FlowStatus::Closed, "eof", None, 1, 2);
    assert_eq!(store.state().retained_flows, 0);
    assert_eq!(store.state().total_bytes, 0);
}

#[test]
fn redacts_credentials_query_strings_headers_and_tokens() {
    let fixtures = [
        (
            "dial https://alice:supersecret@proxy.test:8443/api/v1?token=tok123&api_key=k99#frag failed",
            &["alice", "supersecret", "tok123", "k99", "frag"][..],
            &["https://[REDACTED]@proxy.test:8443/api/v1?[REDACTED]"][..],
        ),
        (
            "Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.secretpayload Cookie: session=abc123xyz",
            &["eyJhbGciOiJIUzI1NiJ9", "secretpayload", "abc123xyz"][..],
            &["[REDACTED]"][..],
        ),
        (
            "upstream error password=my-pass-123 secret=topsecret /search?q=private-history&user=bob",
            &["my-pass-123", "topsecret", "private-history", "bob"][..],
            &["[REDACTED]"][..],
        ),
        (
            "Proxy-Authorization: Basic dXNlcjpwYXNz",
            &["dXNlcjpwYXNz"][..],
            &["[REDACTED]"][..],
        ),
    ];

    for (raw, forbidden, expected) in fixtures {
        let cleaned = sanitize_trace_text(raw);
        for secret in forbidden {
            assert!(
                !cleaned.contains(secret),
                "leaked `{secret}` in sanitized output `{cleaned}` (from `{raw}`)"
            );
        }
        for needle in expected {
            assert!(
                cleaned.contains(needle),
                "expected `{needle}` in `{cleaned}` (from `{raw}`)"
            );
        }
    }

    assert_eq!(
        sanitize_host("https://user:pass@api.example.test:443/secret?token=1"),
        "api.example.test:443"
    );
    assert_eq!(
        sanitize_destination("user:pass@sub.example.test/path?x=1", None, 443),
        "sub.example.test:443"
    );
    assert_eq!(
        sanitize_upstream_endpoint("https", "user:pass@dns.example.test/dns-query?k=v", 443),
        "https://dns.example.test:443"
    );
}

#[test]
fn enforce_budget_evicts_other_flows_when_protected_flow_is_oldest_active() {
    let store = Arc::new(ConnectionTraceStore::new(ConnectionTraceConfig {
        enable: true,
        max_events_per_flow: 32,
        max_bytes_per_flow: 4096,
        max_flows: 4,
        max_total_bytes: 64 * 1024,
        retention_ttl: Duration::from_secs(60),
        max_active_lifetime: Duration::from_secs(60),
    }));

    // f1 is at the very front of `order`, followed by f2.
    let g1 = store.begin_flow(|| test_init("f1", "oldest.test")).unwrap();
    let _g2 = store.begin_flow(|| test_init("f2", "newer.test")).unwrap();

    // Set budget just below two flows + 1 event so recording on f1 (protect_id = "f1")
    // must scan past f1 in `order` and evict f2 instead of breaking early.
    let two_flows_bytes = store.state().total_bytes;
    store
        .update_state(ConnectionTracePatch {
            max_total_bytes: Some(two_flows_bytes + 16),
            ..Default::default()
        })
        .unwrap();
    assert_eq!(store.state().retained_flows, 2);

    g1.record(TraceStage::RuleMatch {
        mode: "rule",
        rule_index: Some(0),
        sub_rule: None,
        rule_type: Some("DOMAIN".to_owned()),
        rule_payload: Some("oldest.test".to_owned()),
        target: "PROXY".to_owned(),
        action: "match",
    });

    let st = store.state();
    assert_eq!(st.retained_flows, 1);
    assert!(st.total_bytes <= st.max_total_bytes);
    assert!(store.get("f1").is_some(), "protected oldest flow kept");
    assert!(
        store.get("f2").is_none(),
        "other active flow behind protect_id must be evicted"
    );
    assert_eq!(store.get("f1").unwrap().events.len(), 1);
}

#[test]
fn enforce_budget_keeps_protected_completed_flow_eligible_for_terminated_first_eviction() {
    let store = Arc::new(ConnectionTraceStore::new(ConnectionTraceConfig {
        enable: true,
        max_events_per_flow: 32,
        max_bytes_per_flow: 4096,
        max_flows: 2,
        max_total_bytes: 64 * 1024,
        retention_ttl: Duration::from_secs(60),
        max_active_lifetime: Duration::from_secs(60),
    }));

    let g1 = store.begin_flow(|| test_init("f1", "done.test")).unwrap();
    let _g2 = store.begin_flow(|| test_init("f2", "active.test")).unwrap();

    // Tighten byte budget slightly below two flows + terminal outcome so finishing f1
    // enters `enforce_budget(Some("f1"))`, pops f1 from `completed_order`, and MUST
    // push f1 back onto `completed_order` rather than discarding it from that queue.
    let two_flows = store.state().total_bytes;
    store
        .update_state(ConnectionTracePatch {
            max_total_bytes: Some(two_flows + 1),
            ..Default::default()
        })
        .unwrap();
    g1.finish(
        FlowStatus::Failed,
        "dial_failed",
        Some("connection refused by upstream peer"),
        0,
        0,
    );
    // f2 was evicted during f1's finish due to tight byte budget; restore budget and add f2 + f3.
    store
        .update_state(ConnectionTracePatch {
            max_total_bytes: Some(64 * 1024),
            ..Default::default()
        })
        .unwrap();
    let _g2_new = store
        .begin_flow(|| test_init("f2b", "active2.test"))
        .unwrap();
    assert_eq!(store.state().retained_flows, 2);

    // Adding f3 under max_flows=2 must evict completed `f1` first, NOT active `f2b`.
    let _g3 = store
        .begin_flow(|| test_init("f3", "active3.test"))
        .unwrap();
    assert!(
        store.get("f1").is_none(),
        "previously protected completed flow must still be evicted before active flows"
    );
    assert!(
        store.get("f2b").is_some(),
        "active flow must survive when a completed flow is available to evict"
    );
    assert!(store.get("f3").is_some());
}
