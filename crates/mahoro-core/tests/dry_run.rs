use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr};
use std::sync::Arc;

use mahoro_common::constant::{DnsMode, TunnelMode};
use mahoro_common::metadata::{InboundType, Metadata};
use mahoro_core::config::parse_and_validate;
use mahoro_core::stats::ConnectionManager;
use mahoro_core::tunnel::Tunnel;

fn tunnel(config: &str) -> Arc<Tunnel> {
    let config =
        parse_and_validate(format!("find-process-mode: 'off'\n{config}").as_bytes()).unwrap();
    Tunnel::from_validated_config(&config, None, ConnectionManager::new()).unwrap()
}

fn request(host: &str) -> Metadata {
    Metadata {
        host: host.to_owned(),
        dst_port: 443,
        inbound_type: InboundType::Tun,
        ..Default::default()
    }
}

#[tokio::test]
async fn indexed_and_linear_probes_keep_the_real_slot_without_accounting() {
    for padding in [0, 20] {
        let mut config = String::from(
            "proxy-groups:\n  - {name: inner, type: select, proxies: [REJECT-DROP, DIRECT]}\n  - {name: outer, type: select, proxies: [inner]}\nrules:\n",
        );
        for index in 0..padding {
            config.push_str(&format!("  - DOMAIN,no-{index}.test,DIRECT\n"));
        }
        config.push_str("  - DOMAIN,same.test,outer\n  - DOMAIN,same.test,PASS\n  - DOMAIN,same.test,outer\n  - MATCH,DIRECT\n");
        let tunnel = tunnel(&config);
        tunnel.set_rules_disabled(&HashMap::from([(padding, true)]));
        let preview = tunnel.dry_run_match(request("same.test")).await.unwrap();
        assert_eq!(preview.mode, TunnelMode::Rule);
        assert_eq!(preview.rule_index, padding + 3);
        assert_eq!(preview.rule_total, padding + 4);
        assert_eq!(preview.rule_type, "Domain");
        assert_eq!(preview.rule_payload, "same.test");
        assert_eq!(preview.adapter, "outer");
        assert_eq!(preview.chain, ["outer", "inner", "REJECT-DROP"]);
        assert!(preview.blocked && !preview.direct);
        tunnel.select_proxy("inner", "DIRECT").unwrap();
        let changed = tunnel.dry_run_match(request("same.test")).await.unwrap();
        assert!(changed.direct && !changed.blocked);
        assert_eq!(changed.chain, ["outer", "inner", "DIRECT"]);
        assert!(tunnel.stats().is_empty());
        assert!(
            tunnel
                .rules_info()
                .iter()
                .all(|rule| rule.hit_count == 0 && rule.miss_count == 0)
        );
        let actual = tunnel.match_proxy(&mut request("same.test")).await;
        assert_eq!(actual.adapter.name(), preview.adapter);
        let counters = tunnel.rules_info();
        assert_eq!(counters[padding].hit_count, 0);
        assert_eq!(counters[padding + 2].hit_count, 1);
        if padding != 0 {
            assert_eq!(counters[0].miss_count, 1);
        }
    }
}

#[tokio::test]
async fn rematch_uses_the_final_table_and_hosts_without_dialing() {
    let tunnel = tunnel(
        "hosts:\n  chosen.test: 192.0.2.7\nproxies:\n  - {name: again, type: rematch, target-sub-rule: local}\nsub-rules:\n  local:\n    - DOMAIN,other.test,REJECT\n    - IP-CIDR,192.0.2.0/24,DIRECT,no-resolve\n    - MATCH,REJECT\nrules:\n  - MATCH,again\n",
    );
    let result = tunnel.dry_run_match(request("chosen.test")).await.unwrap();
    assert_eq!((result.rule_index, result.rule_total), (2, 3));
    assert_eq!(
        result.resolved_ip,
        Some(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 7)))
    );
    assert_eq!(result.dns_mode, DnsMode::Hosts);
    assert_eq!(result.rule_payload, "192.0.2.0/24");
    assert!(result.direct && !result.blocked);
    assert_eq!(tunnel.rules_info()[0].hit_count, 0);
    assert!(tunnel.stats().is_empty());
}

#[tokio::test]
async fn lookup_free_preview_recovers_existing_fakeip_without_creating_a_new_lease() {
    let tunnel = tunnel(
        "dns:\n  enable: true\n  enhanced-mode: fake-ip\n  fake-ip-range: 198.18.0.1/16\nrules:\n  - DOMAIN,leased.test,REJECT\n  - MATCH,DIRECT\n",
    );
    let answer = tunnel.resolver().resolve_ip("leased.test").await.unwrap();
    assert!(answer.from_fakeip);
    let address = answer.ips[0];
    let query = format!(r#"{{"ip":"{address}","port":443,"explain":true}}"#);
    let prediction = serde_json::to_value(tunnel.predict(query.as_bytes()).await.unwrap()).unwrap();
    assert_eq!(prediction["decision"]["blocked"], true);
    assert_eq!(prediction["decision"]["rule_index"], 1);
    assert_eq!(
        tunnel.resolver().lookup_fakeip_host(address).as_deref(),
        Some("leased.test")
    );
    assert_eq!(tunnel.rules_info()[0].hit_count, 0);
    assert!(tunnel.stats().is_empty());
}

#[tokio::test]
async fn unmatched_modes_and_explicit_inbound_overrides_do_not_invent_rules() {
    let tunnel = tunnel("rules:\n  - DOMAIN,block.test,REJECT\n");
    let mut target = request("other.test");
    for mode in [TunnelMode::Rule, TunnelMode::Direct, TunnelMode::Global] {
        tunnel.set_mode(mode);
        let result = tunnel.dry_run_match(target.clone()).await.unwrap();
        assert_eq!(result.mode, mode);
        assert_eq!((result.rule_index, result.rule_total), (0, 1));
        assert!(result.rule_type.is_empty() && result.rule_payload.is_empty());
        let real = tunnel.match_proxy(&mut target).await;
        assert_eq!(result.adapter, real.adapter.name());
    }
    target.special_proxy = "REJECT".to_owned();
    assert!(tunnel.dry_run_match(target.clone()).await.unwrap().blocked);
    target.special_proxy = "missing".to_owned();
    assert!(
        tunnel
            .dry_run_match(target)
            .await
            .unwrap_err()
            .to_string()
            .contains("missing")
    );
}
