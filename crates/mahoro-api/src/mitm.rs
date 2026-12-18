use axum::Json;
use axum::body::Bytes;
use axum::extract::{Query, State};
use axum::http::{StatusCode, header};
use axum::response::{IntoResponse, Response};
use mahoro_core::mitm::RuleSummary;
use serde::Deserialize;
use serde_json::{Value, json};

use crate::{ApiError, Controller};

enum CaFormat {
    Pem,
    Der,
}

impl CaFormat {
    fn from_query(params: &[(String, String)]) -> Result<Self, ApiError> {
        match params
            .iter()
            .find(|(key, _)| key == "format")
            .map(|(_, value)| value.as_str())
        {
            None | Some("") => Ok(Self::Pem),
            Some(value) if value.eq_ignore_ascii_case("pem") => Ok(Self::Pem),
            Some(value) if value.eq_ignore_ascii_case("der") => Ok(Self::Der),
            Some(other) => Err(ApiError::new(
                StatusCode::BAD_REQUEST,
                format!("unsupported certificate format: {other}"),
            )),
        }
    }
}

/// Returns live MITM Interception status, Root CA fingerprint, and Pinning state.
pub async fn status(State(state): State<Controller>) -> Json<Value> {
    let Some(runtime) = state.tunnel().mitm_runtime() else {
        return Json(json!({
            "enabled": false,
            "ca_fingerprint": null,
            "leaf_cache_size": 0,
            "auto_bypass_on_pinning": false,
            "pinning_events": [],
            "pinning_bypasses": [],
        }));
    };

    let snapshot = runtime.ca_store.current();
    let leaf_cache_size = runtime.engine.cert_issuer().cache_len();
    let pinning_events: Vec<Value> = runtime
        .pinning
        .recent_events()
        .into_iter()
        .map(|event| {
            json!({
                "timestamp_unix_secs": event.timestamp_unix_secs,
                "client_ip": event.client_ip.map(|ip| ip.to_string()),
                "host": event.host,
                "alert": event.alert,
                "bypass_activated": event.bypass_activated,
            })
        })
        .collect();
    let pinning_bypasses: Vec<Value> = runtime
        .pinning
        .active_bypasses()
        .into_iter()
        .map(|entry| {
            json!({
                "client_ip": entry.client_ip.to_string(),
                "host": entry.host,
                "expires_at_unix_secs": entry.expires_at_unix_secs,
                "remaining_secs": entry.remaining_secs,
            })
        })
        .collect();

    Json(json!({
        "enabled": true,
        "ca_fingerprint": snapshot.ca.fingerprint_sha256(),
        "leaf_cache_size": leaf_cache_size,
        "auto_bypass_on_pinning": runtime.pinning.auto_bypass_enabled(),
        "pinning_events": pinning_events,
        "pinning_bypasses": pinning_bypasses,
    }))
}

/// Exports the active public Root CA certificate as PEM (default) or DER.
///
/// Private key material is never read or returned.
pub async fn ca(
    State(state): State<Controller>,
    Query(params): Query<Vec<(String, String)>>,
) -> Result<Response, ApiError> {
    let format = CaFormat::from_query(&params)?;
    let runtime = state.tunnel().mitm_runtime().ok_or_else(|| {
        ApiError::new(
            StatusCode::NOT_FOUND,
            "MITM is disabled or no Root CA is loaded",
        )
    })?;
    let ca = runtime.ca_store.current().ca;
    let response = match format {
        CaFormat::Pem => (
            [
                (header::CONTENT_TYPE, "application/x-pem-file"),
                (
                    header::CONTENT_DISPOSITION,
                    "attachment; filename=\"mahoro-mitm-ca.crt\"",
                ),
                (header::X_CONTENT_TYPE_OPTIONS, "nosniff"),
            ],
            ca.cert_pem().as_bytes().to_vec(),
        )
            .into_response(),
        CaFormat::Der => (
            [
                (header::CONTENT_TYPE, "application/pkix-cert"),
                (
                    header::CONTENT_DISPOSITION,
                    "attachment; filename=\"mahoro-mitm-ca.der\"",
                ),
                (header::X_CONTENT_TYPE_OPTIONS, "nosniff"),
            ],
            ca.cert_der().to_vec(),
        )
            .into_response(),
    };
    Ok(response)
}

fn rule_summary_json(rule: RuleSummary) -> Value {
    json!({
        "id": rule.id,
        "name": rule.name,
        "tag": rule.tag,
        "kind": rule.kind,
        "pattern": rule.pattern,
        "enabled": rule.enabled,
        "hits": rule.hits,
    })
}

/// Lists all compiled `map-local:` and `rewrite:` rules with live hit counts and enabled state.
pub async fn rewrites(State(state): State<Controller>) -> Json<Value> {
    let rules: Vec<Value> = state
        .tunnel()
        .mitm_rules()
        .map(|bundle| {
            bundle
                .summaries()
                .into_iter()
                .map(rule_summary_json)
                .collect()
        })
        .unwrap_or_default();
    Json(json!({ "rules": rules }))
}

#[derive(Debug, Deserialize)]
struct PatchRewritesRequest {
    id: Option<String>,
    name: Option<String>,
    tag: Option<String>,
    enabled: bool,
}

/// Toggles compiled `map-local:` or `rewrite:` rules at runtime by `id`, `name`, or `tag`.
pub async fn patch_rewrites(
    State(state): State<Controller>,
    body: Bytes,
) -> Result<Json<Value>, ApiError> {
    let payload: PatchRewritesRequest = serde_json::from_slice(&body).map_err(|error| {
        ApiError::new(StatusCode::BAD_REQUEST, format!("invalid JSON: {error}"))
    })?;

    let id = payload
        .id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let name = payload
        .name
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let tag = payload
        .tag
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());

    let selector_count =
        usize::from(id.is_some()) + usize::from(name.is_some()) + usize::from(tag.is_some());
    if selector_count != 1 {
        return Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            "exactly one of `id`, `name`, or `tag` must be specified",
        ));
    }

    let Some(rules) = state.tunnel().mitm_rules() else {
        return Err(ApiError::new(
            StatusCode::NOT_FOUND,
            "no rewrite or map-local rules are configured",
        ));
    };

    let updated: Vec<RuleSummary> = if let Some(id) = id {
        rules
            .set_enabled_by_id(id, payload.enabled)
            .into_iter()
            .collect()
    } else if let Some(name) = name {
        rules.set_enabled_by_name(name, payload.enabled)
    } else if let Some(tag) = tag {
        rules.set_enabled_by_tag(tag, payload.enabled)
    } else {
        Vec::new()
    };

    if updated.is_empty() {
        return Err(ApiError::new(
            StatusCode::NOT_FOUND,
            "no matching rewrite or map-local rule found",
        ));
    }

    let updated_json: Vec<Value> = updated.into_iter().map(rule_summary_json).collect();
    Ok(Json(json!({ "updated": updated_json })))
}

#[cfg(test)]
mod tests {
    use std::net::{IpAddr, Ipv4Addr};
    use std::sync::{Arc, RwLock};

    use axum::body::{Body, to_bytes};
    use axum::http::{Request, StatusCode, header};
    use mahoro_core::config::{RawConfig, RawMitm};
    use mahoro_core::mitm::MitmRuntime;
    use mahoro_core::tunnel::Tunnel;
    use mahoro_mitm::ca::{RootCa, RootCaStore};
    use mahoro_mitm::cert::CertIdentity;
    use mahoro_mitm::interceptor::NoopInterceptor;
    use mahoro_mitm::matcher::HostPortMatcher;
    use mahoro_outbound::adapter::BoxFuture;
    use rustls::AlertDescription;
    use serde_json::{Value, json};
    use tower::ServiceExt;

    use crate::{ConfigChange, ConfigRuntime, Controller, RunningConfig};

    struct SwappableRuntime(RwLock<RunningConfig>);

    impl ConfigRuntime for SwappableRuntime {
        fn current(&self) -> RunningConfig {
            self.0.read().unwrap().clone()
        }

        fn apply(&self, _change: ConfigChange) -> BoxFuture<'_, Result<(), String>> {
            Box::pin(async { Ok(()) })
        }
    }

    fn build_runtime(secret: &str) -> (Arc<SwappableRuntime>, axum::Router) {
        let raw = RawConfig {
            secret: secret.to_owned(),
            ..Default::default()
        };
        let tunnel = Tunnel::from_raw_config(&raw, None).unwrap();
        let runtime = Arc::new(SwappableRuntime(RwLock::new(RunningConfig {
            raw: Arc::new(raw),
            tunnel,
        })));
        let router = Controller::new(runtime.clone()).router();
        (runtime, router)
    }

    fn enable_mitm(tunnel: &Arc<Tunnel>, auto_bypass: bool) -> (Arc<RootCa>, Arc<MitmRuntime>) {
        let raw = RawConfig {
            mitm: RawMitm {
                enable: true,
                auto_bypass_on_pinning: auto_bypass,
                client_fingerprint: "none".to_owned(),
                ..Default::default()
            },
            ..Default::default()
        };
        let ca = Arc::new(RootCa::generate().unwrap());
        let store = Arc::new(RootCaStore::new(Arc::clone(&ca)));
        let matcher = Arc::new(HostPortMatcher::new(&["*.example.com"], &["443"]).unwrap());
        let mitm = Arc::new(
            MitmRuntime::from_config(&raw, matcher, store, tunnel, Arc::new(NoopInterceptor))
                .unwrap(),
        );
        tunnel.set_mitm_runtime(Some(Arc::clone(&mitm)));
        (ca, mitm)
    }

    async fn get_response(
        router: &axum::Router,
        uri: &str,
        auth: Option<&str>,
    ) -> (StatusCode, axum::http::HeaderMap, Vec<u8>) {
        let mut req = Request::builder().uri(uri);
        if let Some(auth) = auth {
            req = req.header(header::AUTHORIZATION, auth);
        }
        let resp = router
            .clone()
            .oneshot(req.body(Body::empty()).unwrap())
            .await
            .unwrap();
        let status = resp.status();
        let headers = resp.headers().clone();
        let body = to_bytes(resp.into_body(), usize::MAX)
            .await
            .unwrap()
            .to_vec();
        (status, headers, body)
    }

    #[tokio::test]
    async fn mitm_routes_require_bearer_secret() {
        let (runtime, router) = build_runtime("top-secret");
        enable_mitm(&runtime.current().tunnel, false);

        for path in [
            "/mitm/status",
            "/mitm/ca",
            "/mitm/status?token=top-secret",
            "/mitm/ca?token=top-secret",
        ] {
            let (status, _, _) = get_response(&router, path, None).await;
            assert_eq!(status, StatusCode::UNAUTHORIZED, "no auth for {path}");

            let (status, _, _) = get_response(&router, path, Some("Bearer wrong")).await;
            assert_eq!(status, StatusCode::UNAUTHORIZED, "wrong auth for {path}");
        }

        let (status, _, _) = get_response(&router, "/mitm/status", Some("Bearer top-secret")).await;
        assert_eq!(status, StatusCode::OK);
        let (status, _, _) = get_response(&router, "/mitm/ca", Some("Bearer top-secret")).await;
        assert_eq!(status, StatusCode::OK);
    }

    #[tokio::test]
    async fn mitm_routes_when_disabled() {
        let (_runtime, router) = build_runtime("");

        let (status, _, body) = get_response(&router, "/mitm/status", None).await;
        assert_eq!(status, StatusCode::OK);
        let parsed: Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(
            parsed,
            json!({
                "enabled": false,
                "ca_fingerprint": null,
                "leaf_cache_size": 0,
                "auto_bypass_on_pinning": false,
                "pinning_events": [],
                "pinning_bypasses": [],
            })
        );

        let (status, _, body) = get_response(&router, "/mitm/ca", None).await;
        assert_eq!(status, StatusCode::NOT_FOUND);
        let parsed: Value = serde_json::from_slice(&body).unwrap();
        assert!(parsed["message"].is_string());

        let (status, _, body) = get_response(&router, "/mitm/ca?format=p12", None).await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        let parsed: Value = serde_json::from_slice(&body).unwrap();
        assert!(parsed["message"].is_string());
    }

    #[tokio::test]
    async fn mitm_ca_exports_public_pem_and_der_without_private_key() {
        let (runtime, router) = build_runtime("secret");
        let (ca, _) = enable_mitm(&runtime.current().tunnel, false);
        let auth = Some("Bearer secret");

        for uri in ["/mitm/ca", "/mitm/ca?format=pem", "/mitm/ca?format=PEM"] {
            let (status, headers, body) = get_response(&router, uri, auth).await;
            assert_eq!(status, StatusCode::OK, "{uri}");
            assert_eq!(headers[header::CONTENT_TYPE], "application/x-pem-file");
            assert_eq!(
                headers[header::CONTENT_DISPOSITION],
                "attachment; filename=\"mahoro-mitm-ca.crt\""
            );
            assert_eq!(headers[header::X_CONTENT_TYPE_OPTIONS], "nosniff");
            assert_eq!(body, ca.cert_pem().as_bytes());
            let text = std::str::from_utf8(&body).unwrap();
            assert!(text.contains("BEGIN CERTIFICATE"));
            assert!(!text.contains("PRIVATE KEY"));
            assert!(!text.contains(ca.key_pem()));
        }

        for uri in ["/mitm/ca?format=der", "/mitm/ca?format=DER"] {
            let (status, headers, body) = get_response(&router, uri, auth).await;
            assert_eq!(status, StatusCode::OK, "{uri}");
            assert_eq!(headers[header::CONTENT_TYPE], "application/pkix-cert");
            assert_eq!(
                headers[header::CONTENT_DISPOSITION],
                "attachment; filename=\"mahoro-mitm-ca.der\""
            );
            assert_eq!(headers[header::X_CONTENT_TYPE_OPTIONS], "nosniff");
            assert_eq!(body, ca.cert_der());
            assert!(
                !body
                    .windows(b"PRIVATE KEY".len())
                    .any(|w| w == b"PRIVATE KEY")
            );
        }

        let (status, _, body) = get_response(&router, "/mitm/ca?format=p12", auth).await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        let parsed: Value = serde_json::from_slice(&body).unwrap();
        assert!(parsed["message"].is_string());
    }

    #[tokio::test]
    async fn mitm_status_reflects_leaf_cache_pinning_and_tunnel_swap() {
        let (runtime, router) = build_runtime("secret");
        let auth = Some("Bearer secret");
        let (ca1, mitm1) = enable_mitm(&runtime.current().tunnel, true);

        mitm1
            .engine
            .cert_issuer()
            .issue(&CertIdentity::dns("api.example.com"))
            .await
            .unwrap();
        let client_ip = IpAddr::V4(Ipv4Addr::LOCALHOST);
        mitm1.pinning.record_handshake_failure(
            Some(client_ip),
            "pin.example.com",
            AlertDescription::UnknownCA,
        );
        mitm1.pinning.record_handshake_failure(
            Some(client_ip),
            "pin.example.com",
            AlertDescription::UnknownCA,
        );

        let (status, _, body) = get_response(&router, "/mitm/status", auth).await;
        assert_eq!(status, StatusCode::OK);
        let parsed: Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(parsed["enabled"], true);
        assert_eq!(parsed["ca_fingerprint"], ca1.fingerprint_sha256());
        assert_eq!(parsed["leaf_cache_size"], 1);
        assert_eq!(parsed["auto_bypass_on_pinning"], true);

        let events = parsed["pinning_events"].as_array().unwrap();
        assert_eq!(events.len(), 2);
        assert_eq!(events[0]["client_ip"], "127.0.0.1");
        assert_eq!(events[0]["host"], "pin.example.com");
        assert_eq!(events[0]["alert"], "unknown_ca");
        assert_eq!(events[0]["bypass_activated"], true);
        assert!(events[0]["timestamp_unix_secs"].as_u64().unwrap() > 0);
        assert_eq!(events[1]["bypass_activated"], false);

        let bypasses = parsed["pinning_bypasses"].as_array().unwrap();
        assert_eq!(bypasses.len(), 1);
        assert_eq!(bypasses[0]["client_ip"], "127.0.0.1");
        assert_eq!(bypasses[0]["host"], "pin.example.com");
        assert!(bypasses[0]["expires_at_unix_secs"].as_u64().unwrap() > 0);
        assert!(bypasses[0]["remaining_secs"].as_u64().unwrap() > 0);

        // Swapping to a new Tunnel with a fresh MitmRuntime is reflected immediately.
        let next_raw = RawConfig {
            secret: "secret".to_owned(),
            ..Default::default()
        };
        let next_tunnel = Tunnel::from_raw_config(&next_raw, None).unwrap();
        let (ca2, _) = enable_mitm(&next_tunnel, false);
        *runtime.0.write().unwrap() = RunningConfig {
            raw: Arc::new(next_raw),
            tunnel: next_tunnel,
        };

        let (status, _, body) = get_response(&router, "/mitm/status", auth).await;
        assert_eq!(status, StatusCode::OK);
        let parsed: Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(parsed["enabled"], true);
        assert_eq!(parsed["ca_fingerprint"], ca2.fingerprint_sha256());
        assert_eq!(parsed["leaf_cache_size"], 0);
        assert_eq!(parsed["auto_bypass_on_pinning"], false);
        assert_eq!(parsed["pinning_events"], json!([]));
        assert_eq!(parsed["pinning_bypasses"], json!([]));
    }

    async fn patch_response(
        router: &axum::Router,
        uri: &str,
        auth: Option<&str>,
        body: Value,
    ) -> (StatusCode, Vec<u8>) {
        let mut req = Request::builder()
            .method("PATCH")
            .uri(uri)
            .header(header::CONTENT_TYPE, "application/json");
        if let Some(token) = auth {
            req = req.header(header::AUTHORIZATION, token);
        }
        let resp = router
            .clone()
            .oneshot(req.body(Body::from(body.to_string())).unwrap())
            .await
            .unwrap();
        let status = resp.status();
        let bytes = to_bytes(resp.into_body(), usize::MAX)
            .await
            .unwrap()
            .to_vec();
        (status, bytes)
    }

    #[tokio::test]
    async fn mitm_rewrites_requires_auth_lists_rules_and_toggles_by_id_name_tag() {
        use mahoro_core::mitm::MitmRules;
        use mahoro_mitm::map_local::{MapLocalInterceptor, MapLocalRuleSpec, MapLocalSource};
        use mahoro_mitm::rewrite::{
            RejectKind, RewriteActionSpec, RewriteInterceptor, RewriteRuleSpec,
        };

        let (runtime, router) = build_runtime("secret");
        let auth = Some("Bearer secret");

        // Unauthenticated requests are rejected with 401.
        let (status, _, _) = get_response(&router, "/mitm/rewrites", None).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
        let (status, _) = patch_response(
            &router,
            "/mitm/rewrites",
            None,
            json!({ "id": "r1", "enabled": false }),
        )
        .await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);

        // Empty list before rules are attached; PATCH returns 404.
        let (status, _, body) = get_response(&router, "/mitm/rewrites", auth).await;
        assert_eq!(status, StatusCode::OK);
        let parsed: Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(parsed["rules"], json!([]));
        let (status, _) = patch_response(
            &router,
            "/mitm/rewrites",
            auth,
            json!({ "id": "r1", "enabled": false }),
        )
        .await;
        assert_eq!(status, StatusCode::NOT_FOUND);

        // Attach compiled rules to the tunnel.
        let map_local = Arc::new(
            MapLocalInterceptor::new(vec![
                MapLocalRuleSpec::new(
                    r"^https://mock\.test/a$",
                    MapLocalSource::InlineText("ok".to_owned()),
                )
                .with_id("ml-1")
                .with_name("Mock A")
                .with_tag("dev"),
            ])
            .unwrap(),
        );
        let rewrite = Arc::new(
            RewriteInterceptor::new(vec![
                RewriteRuleSpec::new(
                    r"^https://ads\.test/.*",
                    RewriteActionSpec::Reject(RejectKind::Img),
                )
                .with_id("rw-1")
                .with_name("Block Ads")
                .with_tag("ads"),
                RewriteRuleSpec::new(
                    r"^https://track\.test/.*",
                    RewriteActionSpec::Reject(RejectKind::Dict),
                )
                .with_id("rw-2")
                .with_name("Block Track")
                .with_tag("ads"),
            ])
            .unwrap(),
        );
        runtime
            .current()
            .tunnel
            .set_mitm_rules(Some(Arc::new(MitmRules::new(map_local, rewrite))));

        let (status, _, body) = get_response(&router, "/mitm/rewrites", auth).await;
        assert_eq!(status, StatusCode::OK);
        let parsed: Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(parsed["rules"].as_array().unwrap().len(), 3);

        // Invalid selector combinations return 400.
        let (status, _) =
            patch_response(&router, "/mitm/rewrites", auth, json!({ "enabled": false })).await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        let (status, _) = patch_response(
            &router,
            "/mitm/rewrites",
            auth,
            json!({ "id": "rw-1", "tag": "ads", "enabled": false }),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST);

        // Toggle by tag disables both `ads` rules at once.
        let (status, body) = patch_response(
            &router,
            "/mitm/rewrites",
            auth,
            json!({ "tag": "ads", "enabled": false }),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        let parsed: Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(parsed["updated"].as_array().unwrap().len(), 2);
        assert!(
            parsed["updated"]
                .as_array()
                .unwrap()
                .iter()
                .all(|r| r["enabled"] == false)
        );

        // Toggle by id re-enables rw-1 only.
        let (status, body) = patch_response(
            &router,
            "/mitm/rewrites",
            auth,
            json!({ "id": "rw-1", "enabled": true }),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        let parsed: Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(parsed["updated"][0]["id"], "rw-1");
        assert_eq!(parsed["updated"][0]["enabled"], true);

        // Toggle by name disables Mock A.
        let (status, body) = patch_response(
            &router,
            "/mitm/rewrites",
            auth,
            json!({ "name": "Mock A", "enabled": false }),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        let parsed: Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(parsed["updated"][0]["id"], "ml-1");
        assert_eq!(parsed["updated"][0]["enabled"], false);

        // Unknown rule returns 404.
        let (status, _) = patch_response(
            &router,
            "/mitm/rewrites",
            auth,
            json!({ "id": "does-not-exist", "enabled": true }),
        )
        .await;
        assert_eq!(status, StatusCode::NOT_FOUND);
    }
}
