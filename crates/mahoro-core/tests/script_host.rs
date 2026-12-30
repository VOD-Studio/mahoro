#![cfg(feature = "mitm-script")]

use std::io;
use std::net::{Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::Duration;

use mahoro_common::constant::TunnelMode;
use mahoro_common::metadata::Metadata;
use mahoro_core::cache::{CacheStore, SCRIPT_STORE_KEY_SIZE_LIMIT, SCRIPT_STORE_VALUE_SIZE_LIMIT};
use mahoro_core::config::{RawConfig, RawMitm};
use mahoro_core::mitm::MitmRuntime;
use mahoro_core::script::{CacheScriptStore, TunnelScriptHttpClient};
use mahoro_core::stats::ConnectionManager;
use mahoro_core::tunnel::Tunnel;
use mahoro_dns::resolver::{DnsResolver, ResolverConfig};
use mahoro_mitm::ca::{RootCa, RootCaStore};
use mahoro_mitm::interceptor::{Interceptor, RequestAction, RequestContext};
use mahoro_mitm::matcher::HostPortMatcher;
use mahoro_net::dialer::{DialOptions, Dialer};
use mahoro_outbound::adapter::{
    BoxFuture, BoxedStream, DelayHistory, DialContext, ProxyAdapter, ProxyType,
};
use mahoro_script::{
    QuickJsRuntime, ScriptBody, ScriptCompat, ScriptDone, ScriptHostServices, ScriptInvocation,
    ScriptRuntime, ScriptRuntimeConfig, ScriptStore,
};
use mahoro_tls::ca::build_server_config;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio_rustls::TlsAcceptor;

#[tokio::test]
async fn persistent_store_persists_across_reopen_isolates_storage_and_enforces_quotas() {
    let dir = tempfile::tempdir().unwrap();
    let db_path = dir.path().join("mahoro-cache.redb");

    // 1. Write via JS `$persistentStore` and QX `$prefs` alongside Mihomo `/storage`.
    {
        let cache = Arc::new(CacheStore::open(&db_path).unwrap());
        cache.set_storage("mihomo-key", b"mihomo-val").unwrap();

        let store = Arc::new(CacheScriptStore::with_total_limit(
            Arc::clone(&cache),
            1024, // Small 1 KiB budget to exercise quota enforcement cleanly.
        ));
        let runtime = QuickJsRuntime::new(
            ScriptRuntimeConfig::default(),
            ScriptHostServices {
                store: Some(Arc::clone(&store) as Arc<dyn ScriptStore>),
                ..ScriptHostServices::default()
            },
        );

        let mut inv = ScriptInvocation::new(
            "store-write",
            r#"
            const ok1 = $persistentStore.write("tok-123", "auth_token");
            const ok2 = $prefs.setValueForKey("qx-val", "qx_key");
            const okDel = $persistentStore.write("temp", "ephemeral");
            const removed = $persistentStore.remove("ephemeral");
            const overKey = $persistentStore.write("v", "k".repeat(300));
            const overVal = $persistentStore.write("v".repeat(2000), "big");
            $done({
                body: JSON.stringify({
                    ok1, ok2, okDel, removed, overKey, overVal,
                    read1: $persistentStore.read("auth_token"),
                    read2: $prefs.valueForKey("qx_key"),
                    gone: $persistentStore.read("ephemeral")
                })
            });
            "#,
        );
        inv.compat = ScriptCompat::Qx;
        let out = runtime.execute(inv).await.unwrap();
        let ScriptDone::Mutate(m) = out.done else {
            panic!("expected Mutate");
        };
        let ScriptBody::Text(json_str) = m.body.unwrap() else {
            panic!("expected Text");
        };
        let v: serde_json::Value = serde_json::from_str(&json_str).unwrap();
        assert_eq!(v["ok1"], true);
        assert_eq!(v["ok2"], true);
        assert_eq!(v["okDel"], true);
        assert_eq!(v["removed"], true);
        assert_eq!(v["overKey"], false);
        assert_eq!(v["overVal"], false);
        assert_eq!(v["read1"], "tok-123");
        assert_eq!(v["read2"], "qx-val");
        assert!(v["gone"].is_null());

        // Verify direct quota boundaries on CacheStore.
        assert!(
            cache
                .set_script_store(&"k".repeat(SCRIPT_STORE_KEY_SIZE_LIMIT + 1), "v")
                .is_err()
        );
        assert!(
            cache
                .set_script_store("ok", &"v".repeat(SCRIPT_STORE_VALUE_SIZE_LIMIT + 1))
                .is_err()
        );
        // Mihomo `/storage` table is completely isolated.
        assert_eq!(
            cache.get_storage("mihomo-key").unwrap().as_deref(),
            Some(b"mihomo-val".as_slice())
        );
    }

    // 2. Reopen database and confirm durability across daemon restart.
    let reopened = Arc::new(CacheStore::open(&db_path).unwrap());
    assert_eq!(
        reopened.get_script_store("auth_token").unwrap().as_deref(),
        Some("tok-123")
    );
    assert_eq!(
        reopened.get_script_store("qx_key").unwrap().as_deref(),
        Some("qx-val")
    );
    assert!(reopened.get_script_store("ephemeral").unwrap().is_none());
    assert_eq!(
        reopened.get_storage("mihomo-key").unwrap().as_deref(),
        Some(b"mihomo-val".as_slice())
    );
}

#[tokio::test]
async fn http_client_routes_anti_recursively_verifies_tls_supports_binary_policy_and_caps() {
    struct CountingAdapter {
        name: String,
        target: SocketAddr,
        dials: Arc<AtomicUsize>,
        all_skip_mitm: Arc<AtomicBool>,
    }

    impl ProxyAdapter for CountingAdapter {
        fn name(&self) -> &str {
            &self.name
        }

        fn proxy_type(&self) -> ProxyType {
            ProxyType::Direct
        }

        fn support_udp(&self) -> bool {
            false
        }

        fn record_delay(&self, _: u16) {}

        fn delay_history(&self) -> Vec<DelayHistory> {
            Vec::new()
        }

        fn dial_tcp<'a>(
            &'a self,
            metadata: &'a Metadata,
            _ctx: &'a DialContext,
        ) -> BoxFuture<'a, io::Result<BoxedStream>> {
            self.dials.fetch_add(1, Ordering::SeqCst);
            if !metadata.skip_mitm {
                self.all_skip_mitm.store(false, Ordering::SeqCst);
            }
            let addr = self.target;
            Box::pin(async move {
                let s = TcpStream::connect(addr).await?;
                Ok(Box::new(s) as BoxedStream)
            })
        }
    }

    // Sentinel MITM interceptor: must NEVER be invoked by `$httpClient` even though
    // `mitm` matches `script-api.test`!
    struct FailIfMitmRecursed(Arc<AtomicUsize>);
    impl Interceptor for FailIfMitmRecursed {
        fn on_request<'a>(
            &'a self,
            _ctx: &'a RequestContext,
            _req: &'a mut mahoro_mitm::http::Request<()>,
        ) -> mahoro_mitm::BoxFuture<'a, RequestAction> {
            self.0.fetch_add(1, Ordering::SeqCst);
            Box::pin(std::future::ready(RequestAction::Continue))
        }
    }

    let cert = rcgen::generate_simple_self_signed(vec!["script-api.test".to_owned()]).unwrap();
    let cert_pem = cert.cert.pem();
    let server_cfg = build_server_config(
        cert_pem.as_bytes(),
        cert.signing_key.serialize_pem().as_bytes(),
        vec![b"http/1.1".to_vec()],
    )
    .unwrap();
    let acceptor = TlsAcceptor::from(server_cfg);
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let origin_addr = listener.local_addr().unwrap();

    let origin_task = tokio::spawn(async move {
        while let Ok((tcp, _)) = listener.accept().await {
            let acceptor = acceptor.clone();
            tokio::spawn(async move {
                let Ok(mut tls) = acceptor.accept(tcp).await else {
                    return;
                };
                let mut buf = vec![0u8; 4096];
                let Ok(n) = tls.read(&mut buf).await else {
                    return;
                };
                if n == 0 {
                    return;
                }
                let text = String::from_utf8_lossy(&buf[..n]);
                let first = text.lines().next().unwrap_or("");
                if first.contains("/slow") {
                    tokio::time::sleep(Duration::from_secs(5)).await;
                    return;
                }
                if first.contains("/bin") {
                    let bytes = [0x01u8, 0x02, 0xFE, 0xFF];
                    let head = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        bytes.len()
                    );
                    let _ = tls.write_all(head.as_bytes()).await;
                    let _ = tls.write_all(&bytes).await;
                    let _ = tls.shutdown().await;
                    return;
                }
                let body_part = text.split_once("\r\n\r\n").map_or("", |(_, b)| b);
                let out = format!("ok|{first}|{body_part}");
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    out.len(),
                    out
                );
                let _ = tls.write_all(resp.as_bytes()).await;
                let _ = tls.shutdown().await;
            });
        }
    });

    // Build Tunnel with MITM enabled on `script-api.test` to prove zero recursion.
    let tunnel = Arc::new(Tunnel::new(
        TunnelMode::Direct,
        Arc::new(DnsResolver::new(ResolverConfig::default())),
        Arc::new(Dialer::new(DialOptions::default())),
        ConnectionManager::new(),
        None,
    ));
    let direct_dials = Arc::new(AtomicUsize::new(0));
    let custom_dials = Arc::new(AtomicUsize::new(0));
    let all_skip = Arc::new(AtomicBool::new(true));
    tunnel.insert_proxy(Arc::new(CountingAdapter {
        name: "DIRECT".to_owned(),
        target: origin_addr,
        dials: Arc::clone(&direct_dials),
        all_skip_mitm: Arc::clone(&all_skip),
    }));
    tunnel.insert_proxy(Arc::new(CountingAdapter {
        name: "CUSTOM_POLICY".to_owned(),
        target: origin_addr,
        dials: Arc::clone(&custom_dials),
        all_skip_mitm: Arc::clone(&all_skip),
    }));

    let mitm_hits = Arc::new(AtomicUsize::new(0));
    let ca = Arc::new(RootCa::generate().unwrap());
    let ca_store = Arc::new(RootCaStore::new(ca));
    let matcher = Arc::new(
        HostPortMatcher::new(&["script-api.test"], &[origin_addr.port().to_string()]).unwrap(),
    );
    let mut raw_strict = RawConfig {
        mitm: RawMitm {
            enable: true,
            skip_cert_verify: false,
            client_fingerprint: "none".to_owned(),
            ..RawMitm::default()
        },
        ..RawConfig::default()
    };
    let mitm_rt = Arc::new(
        MitmRuntime::from_config(
            &raw_strict,
            matcher,
            ca_store,
            &tunnel,
            Arc::new(FailIfMitmRecursed(Arc::clone(&mitm_hits))),
        )
        .unwrap(),
    );
    tunnel.set_mitm_runtime(Some(mitm_rt));

    // 1. Strict TLS rejects untrusted self-signed cert by default, succeeds with `insecure: true`.
    let strict_client =
        Arc::new(TunnelScriptHttpClient::from_config(&raw_strict, &tunnel).unwrap());
    let strict_runtime = QuickJsRuntime::new(
        ScriptRuntimeConfig {
            max_subrequests: 3,
            default_timeout: Duration::from_secs(5),
            ..ScriptRuntimeConfig::default()
        },
        ScriptHostServices {
            http_client: Some(strict_client),
            ..ScriptHostServices::default()
        },
    );
    let url_base = format!("https://script-api.test:{}", origin_addr.port());
    let out = strict_runtime
        .execute(ScriptInvocation::new(
            "tls-verify-check",
            format!(
                r#"
                $httpClient.get("{url_base}/hello", function(err1) {{
                    $httpClient.post({{
                        url: "{url_base}/bin",
                        insecure: true,
                        "binary-mode": true,
                        policy: "CUSTOM_POLICY",
                        body: "req-data"
                    }}, function(err2, resp2, data2) {{
                        $done({{
                            body: JSON.stringify({{
                                strictFailed: err1 !== null,
                                insecureErr: err2,
                                status2: resp2 ? resp2.status : 0,
                                bytes: data2 ? Array.from(data2) : []
                            }})
                        }});
                    }});
                }});
                "#
            ),
        ))
        .await
        .unwrap();
    let ScriptDone::Mutate(m) = out.done else {
        panic!("expected Mutate");
    };
    let ScriptBody::Text(text) = m.body.unwrap() else {
        panic!("expected Text");
    };
    let v: serde_json::Value = serde_json::from_str(&text).unwrap();
    assert_eq!(v["strictFailed"], true);
    assert!(v["insecureErr"].is_null());
    assert_eq!(v["status2"], 200);
    assert_eq!(v["bytes"], serde_json::json!([1, 2, 254, 255]));
    assert_eq!(custom_dials.load(Ordering::SeqCst), 1);
    assert_eq!(mitm_hits.load(Ordering::SeqCst), 0);
    assert!(all_skip.load(Ordering::SeqCst));

    // 2. Trusted custom CA + QX `$task.fetch` + subrequest cap enforcement (max_subrequests = 2).
    raw_strict.tls.custom_certificates.push(cert_pem);
    let trusted_client =
        Arc::new(TunnelScriptHttpClient::from_config(&raw_strict, &tunnel).unwrap());
    let capped_runtime = QuickJsRuntime::new(
        ScriptRuntimeConfig {
            max_subrequests: 2,
            default_timeout: Duration::from_secs(5),
            ..ScriptRuntimeConfig::default()
        },
        ScriptHostServices {
            http_client: Some(trusted_client),
            ..ScriptHostServices::default()
        },
    );
    let mut qx_inv = ScriptInvocation::new(
        "qx-fetch-and-cap",
        format!(
            r#"
            (async () => {{
                const r1 = await $task.fetch({{ url: "{url_base}/one", method: "POST", body: "payload1" }});
                const r2 = await $task.fetch("{url_base}/two");
                let capErr = "";
                try {{
                    await $task.fetch("{url_base}/three");
                }} catch (e) {{
                    capErr = e.error || String(e);
                }}
                $done({{
                    body: JSON.stringify({{
                        s1: r1.statusCode,
                        b1: r1.body,
                        s2: r2.statusCode,
                        capErr
                    }})
                }});
            }})();
            "#
        ),
    );
    qx_inv.compat = ScriptCompat::Qx;
    let out = capped_runtime.execute(qx_inv).await.unwrap();
    assert_eq!(out.subrequests_used, 2);
    let ScriptDone::Mutate(m) = out.done else {
        panic!("expected Mutate");
    };
    let ScriptBody::Text(text) = m.body.unwrap() else {
        panic!("expected Text");
    };
    let v: serde_json::Value = serde_json::from_str(&text).unwrap();
    assert_eq!(v["s1"], 200);
    assert_eq!(v["b1"], "ok|POST /one HTTP/1.1|payload1");
    assert_eq!(v["s2"], 200);
    assert!(v["capErr"].as_str().unwrap().contains("subrequest limit"));

    // 3. Stalled upstream aborts cleanly within script timeout.
    let mut slow_inv = ScriptInvocation::new(
        "slow-upstream",
        format!(
            r#"
            $httpClient.get("{url_base}/slow", function(err) {{
                $done({{ body: String(err) }});
            }});
            "#
        ),
    );
    slow_inv.timeout = Some(Duration::from_millis(150));
    let slow_res = capped_runtime.execute(slow_inv).await;
    // Either $httpClient delivers timeout error into callback OR invocation hits deadline cleanly.
    match slow_res {
        Ok(out) => {
            let ScriptDone::Mutate(m) = out.done else {
                panic!("unexpected slow outcome: {out:?}");
            };
            let body_bytes = m.body.map(ScriptBody::into_bytes).unwrap_or_default();
            assert!(
                String::from_utf8_lossy(&body_bytes).contains("timed out"),
                "{:?}",
                body_bytes
            );
        }
        Err(mahoro_script::ScriptError::Timeout { .. }) => {}
        Err(other) => panic!("unexpected slow error: {other:?}"),
    }

    origin_task.abort();
}

#[tokio::test]
async fn resolve_modules_deduplicates_remote_script_fetches_and_isolates_unicode_caches() {
    use mahoro_core::config::parse_and_validate_at;
    use mahoro_core::script::{MitmAssetPolicy, resolve_modules_and_scripts};

    let script_hits = Arc::new(AtomicUsize::new(0));
    let script_hits_srv = Arc::clone(&script_hits);
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let addr = listener.local_addr().unwrap();

    let server = tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = listener.accept().await else {
                break;
            };
            let hits = Arc::clone(&script_hits_srv);
            tokio::spawn(async move {
                let mut buf = [0u8; 4096];
                let n = sock.read(&mut buf).await.unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]);
                let path = req
                    .lines()
                    .next()
                    .and_then(|l| l.split_whitespace().nth(1))
                    .unwrap_or("/");
                let body = match path {
                    "/moyu.srmodule" => format!(
                        "#!name=墨鱼去广告模块\n\
                         [Body Rewrite]\n\
                         http-response-jq ^https://api\\.moyu\\.test/a 'del(.ad)'\n\
                         [Script]\n\
                         shared.js = type=http-response, pattern=^https://api\\.moyu\\.test/1, requires-body=1, max-size=0, script-path=http://{addr}/shared.js\n\
                         shared.js = type=http-response, pattern=^https://api\\.moyu\\.test/2, requires-body=1, max-size=0, script-path=http://{addr}/shared.js\n\
                         shared.js = type=http-response, pattern=^https://api\\.moyu\\.test/3, requires-body=1, max-size=-1, script-path=http://{addr}/shared.js\n"
                    ),
                    "/weibo.module" => "#!name=微博去广告模块\n\
                         [URL Rewrite]\n\
                         ^https://api\\.weibo\\.test/ad _ reject\n"
                        .to_owned(),
                    "/shared.js" => {
                        hits.fetch_add(1, Ordering::SeqCst);
                        "$done({});".to_owned()
                    }
                    _ => {
                        let _ = sock
                            .write_all(
                                b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                            )
                            .await;
                        return;
                    }
                };
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                let _ = sock.write_all(resp.as_bytes()).await;
            });
        }
    });

    let home = tempfile::tempdir().unwrap();
    let db_path = home.path().join("cache.db");
    let cache = Arc::new(CacheStore::open(&db_path).unwrap());
    let yaml = format!(
        "scripts:\n\
         \x20 - name: first\n\
         \x20   type: http-response\n\
         \x20   match: ^https://first.test/\n\
         \x20   script-path: http://{addr}/shared.js\n\
         modules:\n\
         \x20 - name: 墨鱼去广告模块\n\
         \x20   url: http://{addr}/moyu.srmodule\n\
         \x20 - name: 微博去广告模块\n\
         \x20   url: http://{addr}/weibo.module\n"
    );
    let validated = parse_and_validate_at(yaml.as_bytes(), home.path()).unwrap();

    let tunnel = Arc::new(Tunnel::new(
        TunnelMode::Direct,
        Arc::new(DnsResolver::new(ResolverConfig::default())),
        Arc::new(Dialer::new(DialOptions::default())),
        ConnectionManager::new(),
        None,
    ));
    tunnel.insert_proxy(Arc::new(mahoro_outbound::outbound::DirectAdapter::new()));

    let bundle = resolve_modules_and_scripts(
        home.path(),
        &validated.raw,
        &validated.modules,
        &validated.scripts,
        &tunnel,
        Some(&cache),
        MitmAssetPolicy::Revalidate,
    )
    .await
    .expect("resolve remote chinese srmodule + module");

    assert_eq!(bundle.scripts.len(), 4);
    assert_eq!(
        script_hits.load(Ordering::SeqCst),
        1,
        "shared remote script-path URL must only be fetched once per resolve pass"
    );
    assert_eq!(bundle.rewrites.len(), 2);
    assert_ne!(bundle.rewrites[0].id, bundle.rewrites[1].id);

    // Distinct non-ASCII modules must save to distinct cache files with preserved extensions.
    let cached: Vec<String> = std::fs::read_dir(home.path().join("modules"))
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    assert_eq!(
        cached.len(),
        2,
        "expected 2 distinct module cache files, got {cached:?}"
    );
    assert!(cached.iter().any(|f| f.ends_with(".srmodule")));
    assert!(cached.iter().any(|f| f.ends_with(".module")));

    // Restart without the first rule and with no time left to download anything.
    server.abort();
    drop(cache);
    let cache = Arc::new(CacheStore::open(&db_path).unwrap());
    let mut raw = validated.raw;
    raw.scripts.clear();
    let offline = resolve_modules_and_scripts(
        home.path(),
        &raw,
        &validated.modules,
        &[],
        &tunnel,
        Some(&cache),
        MitmAssetPolicy::PreferCache {
            deadline: tokio::time::Instant::now(),
        },
    )
    .await
    .expect("each remaining module script must have an independently usable cache");
    assert_eq!(offline.scripts.len(), 3);
    for (script, original) in offline.scripts.iter().zip(&bundle.scripts[1..]) {
        assert_eq!(script.rule.name, original.rule.name);
        assert_eq!(script.code, "$done({});");
    }
}
