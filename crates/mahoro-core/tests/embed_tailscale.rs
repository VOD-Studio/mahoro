#![cfg(all(feature = "embed", unix))]

use std::fs::File;
use std::io::ErrorKind;

use mahoro_core::config::parse_and_validate_at;
use mahoro_core::stats::ConnectionManager;
use mahoro_core::tunnel::Tunnel;

#[tokio::test]
async fn tailscale_login_uses_the_live_provider_state_directory() {
    if !mahoro_outbound::TAILSCALE_ENABLED {
        return;
    }
    let home = tempfile::tempdir().unwrap();
    let state = home.path().join("session");
    std::fs::create_dir(&state).unwrap();
    let owner = File::open(&state).unwrap();
    owner.try_lock().unwrap();
    let config = parse_and_validate_at(
        br#"
proxy-providers:
  local:
    type: file
    path: nodes.yaml
    payload:
      - {name: private, type: tailscale, state-dir: session, tfo: true}
"#,
        home.path(),
    )
    .unwrap();
    let tunnel =
        Tunnel::from_validated_config_at(&config, None, ConnectionManager::new(), home.path())
            .unwrap();
    let context = tunnel.dial_context();
    let provider = tunnel.proxy_providers()["local"].snapshot();
    let result = provider.proxies[0].tailscale_login(&context).await;
    assert_eq!(result.unwrap_err().kind(), ErrorKind::WouldBlock);
    assert!(!state.join("keys.json").exists());
    let direct = tunnel.get_proxy("DIRECT").unwrap();
    assert_eq!(
        direct.tailscale_login(&context).await.unwrap_err().kind(),
        ErrorKind::Unsupported
    );
}
