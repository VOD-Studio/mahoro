use std::sync::{Arc, RwLock};

use axum::body::{Body, to_bytes};
use axum::http::{Request, StatusCode, header};
use mahoro_core::cache::CacheStore;
use mahoro_core::config::parse_and_validate_at;
use mahoro_core::script::{ModuleRegistry, ModuleSummary, ResolvedScript, ScriptManager};
use mahoro_core::tunnel::Tunnel;
use serde_json::{Value, json};
use tower::ServiceExt;

use super::SwappableRuntime;
use crate::{Controller, RunningConfig};

#[tokio::test]
async fn scripts_store_and_modules_endpoints_enforce_auth_run_toggle_and_crud() {
    let home = tempfile::tempdir().unwrap();
    let cache = Arc::new(CacheStore::open(home.path().join("mahoro-cache.redb")).unwrap());
    let cfg = parse_and_validate_at(
        br#"
secret: script-secret
scripts:
  - name: cron-job
    type: cron
    cron: "0 0 1 1 *"
    code: |
      console.log("manual-cron-ok");
      $persistentStore.write("from-cron", "cron_key");
      $done();
"#,
        home.path(),
    )
    .unwrap();
    let tunnel = Tunnel::from_raw_config(&cfg.raw, Some(Arc::clone(&cache))).unwrap();
    let resolved = ResolvedScript::from_local_validated(&cfg.scripts);
    let mgr = Arc::new(
        ScriptManager::new(&cfg.raw, &tunnel, Some(Arc::clone(&cache)), resolved).unwrap(),
    );
    tunnel.set_script_manager(Some(mgr));
    tunnel.set_module_registry(Some(Arc::new(ModuleRegistry::new(vec![ModuleSummary {
        name: "demo-mod".to_owned(),
        format: Some("sgmodule".to_owned()),
        source: "demo.sgmodule".to_owned(),
        enabled: true,
        sha256: Some("a".repeat(64)),
        last_updated: 1_700_000_000,
        mitm_hostnames: 2,
        rewrites: 1,
        map_locals: 0,
        scripts: 0,
        rules: 1,
        warnings: Vec::new(),
    }]))));

    let runtime = Arc::new(SwappableRuntime(RwLock::new(RunningConfig {
        raw: Arc::new(cfg.raw),
        tunnel,
    })));
    let router = Controller::new(runtime).router();

    // 1. All /mitm/scripts* and /mitm/modules* routes reject missing auth with 401.
    for (method, path) in [
        ("GET", "/mitm/scripts"),
        ("PATCH", "/mitm/scripts/cron-job"),
        ("POST", "/mitm/scripts/cron-job/run"),
        ("GET", "/mitm/scripts/store"),
        ("GET", "/mitm/scripts/store/k"),
        ("PUT", "/mitm/scripts/store/k"),
        ("DELETE", "/mitm/scripts/store/k"),
        ("GET", "/mitm/modules"),
        ("PATCH", "/mitm/modules/demo-mod"),
        ("PUT", "/mitm/modules/demo-mod"),
    ] {
        let resp = router
            .clone()
            .oneshot(
                Request::builder()
                    .method(method)
                    .uri(path)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED, "{method} {path}");
    }

    let auth = "Bearer script-secret";

    // 2. POST /mitm/scripts/cron-job/run executes manually and returns logs + duration.
    let run_resp = router
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/mitm/scripts/cron-job/run")
                .header(header::AUTHORIZATION, auth)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(run_resp.status(), StatusCode::OK);
    let run_json: Value =
        serde_json::from_slice(&to_bytes(run_resp.into_body(), usize::MAX).await.unwrap()).unwrap();
    assert_eq!(run_json["ok"], true);
    assert_eq!(run_json["logs"][0]["message"], "manual-cron-ok");

    // 3. GET /mitm/scripts shows run_count == 1, PATCH disables it.
    let list_resp = router
        .clone()
        .oneshot(
            Request::builder()
                .uri("/mitm/scripts")
                .header(header::AUTHORIZATION, auth)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let list_json: Value =
        serde_json::from_slice(&to_bytes(list_resp.into_body(), usize::MAX).await.unwrap())
            .unwrap();
    assert_eq!(list_json["scripts"][0]["name"], "cron-job");
    assert_eq!(list_json["scripts"][0]["run_count"], 1);

    let patch_resp = router
        .clone()
        .oneshot(
            Request::builder()
                .method("PATCH")
                .uri("/mitm/scripts/cron-job")
                .header(header::AUTHORIZATION, auth)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(json!({ "enabled": false }).to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(patch_resp.status(), StatusCode::OK);
    let patch_json: Value =
        serde_json::from_slice(&to_bytes(patch_resp.into_body(), usize::MAX).await.unwrap())
            .unwrap();
    assert_eq!(patch_json["enabled"], false);

    // 4. $persistentStore GET / PUT / DELETE endpoints reflect script writes and CRUD.
    let get_k = router
        .clone()
        .oneshot(
            Request::builder()
                .uri("/mitm/scripts/store/cron_key")
                .header(header::AUTHORIZATION, auth)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(get_k.status(), StatusCode::OK);
    let get_k_json: Value =
        serde_json::from_slice(&to_bytes(get_k.into_body(), usize::MAX).await.unwrap()).unwrap();
    assert_eq!(get_k_json["value"], "from-cron");

    let put_k = router
        .clone()
        .oneshot(
            Request::builder()
                .method("PUT")
                .uri("/mitm/scripts/store/api_key")
                .header(header::AUTHORIZATION, auth)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(json!({ "value": "via-api" }).to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(put_k.status(), StatusCode::OK);

    let store_all = router
        .clone()
        .oneshot(
            Request::builder()
                .uri("/mitm/scripts/store")
                .header(header::AUTHORIZATION, auth)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let store_json: Value =
        serde_json::from_slice(&to_bytes(store_all.into_body(), usize::MAX).await.unwrap())
            .unwrap();
    assert_eq!(store_json["count"], 2);
    assert_eq!(store_json["entries"]["api_key"], "via-api");

    let del_k = router
        .clone()
        .oneshot(
            Request::builder()
                .method("DELETE")
                .uri("/mitm/scripts/store/api_key")
                .header(header::AUTHORIZATION, auth)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(del_k.status(), StatusCode::NO_CONTENT);

    // 5. GET / PATCH / PUT /mitm/modules.
    let mods_resp = router
        .clone()
        .oneshot(
            Request::builder()
                .uri("/mitm/modules")
                .header(header::AUTHORIZATION, auth)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let mods_json: Value =
        serde_json::from_slice(&to_bytes(mods_resp.into_body(), usize::MAX).await.unwrap())
            .unwrap();
    assert_eq!(mods_json["modules"][0]["name"], "demo-mod");

    let mod_patch = router
        .clone()
        .oneshot(
            Request::builder()
                .method("PATCH")
                .uri("/mitm/modules/demo-mod")
                .header(header::AUTHORIZATION, auth)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(json!({ "enabled": false }).to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(mod_patch.status(), StatusCode::OK);
    let mod_patch_json: Value =
        serde_json::from_slice(&to_bytes(mod_patch.into_body(), usize::MAX).await.unwrap())
            .unwrap();
    assert_eq!(mod_patch_json["enabled"], false);
}
