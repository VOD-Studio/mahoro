#![cfg(feature = "embed")]

use mahoro_core::config::{parse_and_validate, parse_and_validate_at};
use mahoro_core::stats::ConnectionManager;
use mahoro_core::tunnel::Tunnel;
use mahoro_outbound::adapter::ProxyAdapter;
use serde_json::{Value, json};

fn definition(proxy: &dyn ProxyAdapter) -> Value {
    let bytes = proxy.raw_definition().unwrap();
    let debug = format!("{:?}", proxy.delay_store());
    assert!(!debug.contains("marker") && !debug.contains(&format!("{bytes:?}")));
    serde_json::from_slice(bytes).unwrap()
}

#[tokio::test]
async fn configured_nodes_keep_auth_and_nested_numbers_but_builtins_and_groups_do_not() {
    let config = parse_and_validate(
        br#"
proxies:
  - name: local
    type: socks5
    server: 127.0.0.1
    port: 1080
    username: client
    password: direct-marker
    tfo: true
    extension: {list: [false, null, {serial: 9007199254740993, weight: 0.125}]}
proxy-groups:
  - {name: pick, type: select, proxies: [local, DIRECT]}
"#,
    )
    .unwrap();
    let tunnel = Tunnel::from_validated_config(&config, None, ConnectionManager::new()).unwrap();
    let local = tunnel.get_proxy("local").unwrap();
    let raw = definition(&*local);
    assert_eq!(raw["username"], "client");
    assert_eq!(raw["password"], "direct-marker");
    assert_eq!(raw["port"], 1080);
    assert_eq!(
        raw["extension"]["list"],
        json!([false, null, {"serial": 9_007_199_254_740_993_u64, "weight": 0.125}])
    );
    assert!(local.info().tfo);
    assert_eq!(
        tunnel.get_proxy("pick").unwrap().now().as_deref(),
        Some("local")
    );
    for name in [
        "DIRECT",
        "REJECT",
        "REJECT-DROP",
        "PASS",
        "COMPATIBLE",
        "PASS-RULE",
        "GLOBAL",
        "pick",
    ] {
        assert!(tunnel.get_proxy(name).unwrap().raw_definition().is_none());
    }
}

#[tokio::test]
async fn provider_definitions_are_independent_across_filter_passes_and_replacement() {
    let home = tempfile::tempdir().unwrap();
    let config = parse_and_validate_at(
        br#"
proxy-providers:
  local:
    type: file
    path: nodes.yaml
    filter: '^X$`^P-'
    override:
      additional-prefix: P-
      override-expr: ['.port += 1']
    payload:
      - {name: X, type: socks5, server: 127.0.0.1, port: 5000, password: first-marker, extra: [{a: 1}]}
      - {name: excluded, type: socks5, server: 127.0.0.1, port: 7000}
"#,
        home.path(),
    )
    .unwrap();
    let tunnel =
        Tunnel::from_validated_config_at(&config, None, ConnectionManager::new(), home.path())
            .unwrap();
    let provider = &tunnel.proxy_providers()["local"];
    let previous = provider.snapshot();
    let replacement = br#"
proxies:
  - {name: X, type: socks5, server: 127.0.0.1, port: 6000, password: second-marker, extra: [{a: 2}]}
"#;
    assert!(
        provider
            .replace_from_bytes(replacement.to_vec())
            .await
            .unwrap()
    );
    let current = provider.snapshot();
    assert_ne!(previous.proxies[0].id(), current.proxies[0].id());
    for (snapshot, port, password, extra) in [
        (previous, 5000, "first-marker", 1),
        (current, 6000, "second-marker", 2),
    ] {
        assert_eq!(snapshot.proxies.len(), 2);
        for (index, name) in ["P-X", "P-P-X"].into_iter().enumerate() {
            let proxy = &snapshot.proxies[index];
            let raw = definition(&**proxy);
            assert_eq!(proxy.name(), name);
            assert_eq!(raw["name"], name);
            assert_eq!(raw["port"], port + index + 1);
            assert_eq!(raw["password"], password);
            assert_eq!(raw["extra"], json!([{"a": extra}]));
        }
    }
}
