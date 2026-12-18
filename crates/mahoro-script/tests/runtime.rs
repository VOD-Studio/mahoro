use std::collections::BTreeMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use bytes::Bytes;
use mahoro_script::{
    ConsoleLevel, QuickJsRuntime, ScriptBody, ScriptCompat, ScriptDone, ScriptError,
    ScriptHostServices, ScriptInvocation, ScriptRequestInput, ScriptResponseInput, ScriptRuntime,
    ScriptRuntimeConfig,
};

#[tokio::test]
async fn infinite_loop_terminates_at_timeout_without_stalling_tokio() {
    let runtime = Arc::new(QuickJsRuntime::new(
        ScriptRuntimeConfig {
            default_timeout: Duration::from_millis(120),
            ..ScriptRuntimeConfig::default()
        },
        ScriptHostServices::default(),
    ));

    // Verify Tokio async tasks stay responsive while JS burns CPU on its dedicated worker.
    let ticks = Arc::new(AtomicUsize::new(0));
    let ticks_bg = Arc::clone(&ticks);
    let ticker = tokio::spawn(async move {
        let mut interval = tokio::time::interval(Duration::from_millis(10));
        for _ in 0..8 {
            interval.tick().await;
            ticks_bg.fetch_add(1, Ordering::SeqCst);
        }
    });

    let start = Instant::now();
    let err = runtime
        .execute(ScriptInvocation::new(
            "infinite-loop",
            "console.log('entering loop'); while (true) {}",
        ))
        .await
        .unwrap_err();
    let elapsed = start.elapsed();

    let _ = ticker.await;
    assert!(
        ticks.load(Ordering::SeqCst) >= 3,
        "Tokio async worker stalled during JS infinite loop"
    );
    assert!(
        elapsed < Duration::from_secs(2),
        "timeout took too long: {elapsed:?}"
    );
    assert!(
        matches!(
            err,
            ScriptError::Timeout {
                timeout_ms: 120,
                ..
            }
        ),
        "expected Timeout error, got: {err:?}"
    );
    assert_eq!(err.logs().len(), 1);
    assert_eq!(err.logs()[0].message, "entering loop");
}

#[tokio::test]
async fn memory_bomb_hits_heap_limit_cleanly_without_crashing() {
    let runtime = QuickJsRuntime::new(
        ScriptRuntimeConfig {
            max_memory_bytes: 2 * 1024 * 1024, // 2 MiB hard cap
            default_timeout: Duration::from_secs(2),
            ..ScriptRuntimeConfig::default()
        },
        ScriptHostServices::default(),
    );

    let err = runtime
        .execute(ScriptInvocation::new(
            "mem-bomb",
            "const arr = []; while (true) { arr.push('A'.repeat(65536)); }",
        ))
        .await
        .unwrap_err();

    assert!(
        matches!(err, ScriptError::MemoryLimit { .. }),
        "expected MemoryLimit error, got: {err:?}"
    );
}

#[tokio::test]
async fn core_host_primitives_done_argument_env_timers_console_and_notification() {
    let runtime = QuickJsRuntime::new(
        ScriptRuntimeConfig::default(),
        ScriptHostServices::default(),
    );

    let mut inv = ScriptInvocation::new(
        "primitives",
        r#"
        console.log("arg:", $argument);
        console.warn("ver:", $environment["mahoro-version"]);
        console.error("err-sample");
        $notification.post("Title", "Sub", "Body", { url: "https://example.com" });

        const canceled = setTimeout(() => {
            console.error("canceled timer must never fire");
        }, 5);
        clearTimeout(canceled);

        setTimeout(() => {
            $done({
                response: {
                    status: 201,
                    headers: { "X-Script": "ok" },
                    body: "hello:" + $argument
                }
            });
            // Duplicate $done must be ignored.
            $done({
                response: { status: 500, body: "duplicate" }
            });
        }, 20);
        "#,
    );
    inv.argument = "mode=fast".to_owned();

    let out = runtime.execute(inv).await.unwrap();
    match out.done {
        ScriptDone::ShortCircuit(resp) => {
            assert_eq!(resp.status, 201);
            assert_eq!(resp.headers.get("X-Script").unwrap(), "ok");
            assert_eq!(resp.body, Bytes::from_static(b"hello:mode=fast"));
        }
        other => panic!("expected ShortCircuit, got {other:?}"),
    }

    assert_eq!(out.logs.len(), 3);
    assert_eq!(out.logs[0].level, ConsoleLevel::Log);
    assert_eq!(out.logs[0].message, "arg: mode=fast");
    assert_eq!(out.logs[1].level, ConsoleLevel::Warn);
    assert!(out.logs[1].message.contains(env!("CARGO_PKG_VERSION")));
    assert_eq!(out.logs[2].level, ConsoleLevel::Error);
    assert_eq!(out.logs[2].message, "err-sample");

    assert_eq!(out.notifications.len(), 1);
    assert_eq!(out.notifications[0].title, "Title");
    assert_eq!(out.notifications[0].subtitle, "Sub");
    assert_eq!(out.notifications[0].body, "Body");
    assert_eq!(
        out.notifications[0].url.as_deref(),
        Some("https://example.com")
    );
}

#[tokio::test]
async fn syntax_and_runtime_exceptions_return_structured_errors_and_binary_body_round_trips() {
    let runtime = QuickJsRuntime::new(
        ScriptRuntimeConfig::default(),
        ScriptHostServices::default(),
    );

    let syntax_err = runtime
        .execute(ScriptInvocation::new("bad-syntax", "function ( {"))
        .await
        .unwrap_err();
    assert!(matches!(syntax_err, ScriptError::Exception { .. }));

    let runtime_err = runtime
        .execute(ScriptInvocation::new(
            "throws",
            "console.log('before'); throw new Error('boom-js');",
        ))
        .await
        .unwrap_err();
    match runtime_err {
        ScriptError::Exception { message, logs } => {
            assert!(message.contains("boom-js"), "{message}");
            assert_eq!(logs.len(), 1);
            assert_eq!(logs[0].message, "before");
        }
        other => panic!("expected Exception, got {other:?}"),
    }

    // Binary bodyBytes Uint8Array round-trip.
    let mut bin_inv = ScriptInvocation::new(
        "bin-mutate",
        r#"
        const bytes = $response.bodyBytes;
        const out = new Uint8Array(bytes.length);
        for (let i = 0; i < bytes.length; i++) out[i] = bytes[i] ^ 0xFF;
        $done({ bodyBytes: out });
        "#,
    );
    bin_inv.binary_body_mode = true;
    bin_inv.response = Some(ScriptResponseInput {
        status: 200,
        headers: BTreeMap::new(),
        body: Some(ScriptBody::Bytes(Bytes::from_static(&[
            0x00, 0x0F, 0xF0, 0xFF,
        ]))),
    });
    let out = runtime.execute(bin_inv).await.unwrap();
    match out.done {
        ScriptDone::Mutate(m) => {
            assert_eq!(
                m.body,
                Some(ScriptBody::Bytes(Bytes::from_static(&[
                    0xFF, 0xF0, 0x0F, 0x00
                ])))
            );
        }
        other => panic!("expected Mutate, got {other:?}"),
    }
}

#[tokio::test]
async fn qx_compat_shim_exposes_notify_and_response_status_code() {
    let runtime = QuickJsRuntime::new(
        ScriptRuntimeConfig::default(),
        ScriptHostServices::default(),
    );

    let mut inv = ScriptInvocation::new(
        "qx-script",
        r#"
        $notify("QX", "Sub", "status=" + $response.statusCode);
        $done({
            status: "HTTP/1.1 202 Accepted",
            body: $request.url + ":" + $response.statusCode
        });
        "#,
    );
    inv.compat = ScriptCompat::Qx;
    inv.request = Some(ScriptRequestInput {
        url: "https://qx.test/api".to_owned(),
        method: "GET".to_owned(),
        headers: BTreeMap::new(),
        body: None,
    });
    inv.response = Some(ScriptResponseInput {
        status: 200,
        headers: BTreeMap::new(),
        body: Some(ScriptBody::Text("orig".to_owned())),
    });

    let out = runtime.execute(inv).await.unwrap();
    assert_eq!(out.notifications.len(), 1);
    assert_eq!(out.notifications[0].body, "status=200");
    match out.done {
        ScriptDone::Mutate(m) => {
            assert_eq!(m.status, Some(202));
            assert_eq!(
                m.body,
                Some(ScriptBody::Text("https://qx.test/api:200".to_owned()))
            );
        }
        other => panic!("expected Mutate, got {other:?}"),
    }
}
