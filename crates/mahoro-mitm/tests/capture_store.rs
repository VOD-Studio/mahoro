use std::io::Write;
use std::sync::Arc;

use bytes::Bytes;
use flate2::Compression;
use flate2::write::GzEncoder;
use mahoro_mitm::capture::{
    CaptureConfig, CaptureEntry, CaptureEvent, CaptureFilter, CaptureStatus, CaptureStore,
    CaptureUpdateKind, CapturedBody, CapturedWsFrame, REDACTED_VALUE, UrlFilter, WsDirection,
};
use mahoro_mitm::matcher::HostPortMatcher;
use mahoro_mitm::rewrite::StatusFilter;

fn make_entry(host: &str, url: &str, method: &str, status: u16, body: Vec<u8>) -> CaptureEntry {
    let len = body.len() as u64;
    CaptureEntry {
        host: host.to_owned(),
        port: 443,
        is_tls: true,
        method: method.to_owned(),
        original_url: url.to_owned(),
        effective_url: url.to_owned(),
        response_status: Some(status),
        response_body: CapturedBody {
            data: Bytes::from(body),
            total_bytes: len,
            truncated: false,
            content_type: Some("application/json".to_owned()),
            content_encoding: None,
        },
        status: CaptureStatus::Completed,
        ..CaptureEntry::default()
    }
}

#[test]
fn fifo_eviction_enforces_max_entries_and_max_memory_deterministically() {
    // 1. Entry-count cap (`max_entries = 3`).
    let store = CaptureStore::new(CaptureConfig {
        max_entries: 3,
        max_memory: 1024 * 1024,
        ..CaptureConfig::default()
    });
    let mut ids = Vec::new();
    for i in 0..5 {
        let id = store
            .insert(make_entry(
                "api.test",
                &format!("https://api.test/item/{i}"),
                "GET",
                200,
                b"ok".to_vec(),
            ))
            .unwrap();
        ids.push(id);
    }
    let state = store.state();
    assert_eq!(state.entry_count, 3);
    assert_eq!(state.evicted_count, 2);
    assert!(store.get(ids[0]).is_none());
    assert!(store.get(ids[1]).is_none());
    assert!(store.get(ids[2]).is_some());
    assert!(store.get(ids[3]).is_some());
    assert!(store.get(ids[4]).is_some());

    // 2. Memory-byte cap (`max_memory = 3000`, each body ~1024 bytes).
    let mem_store = CaptureStore::new(CaptureConfig {
        max_entries: 100,
        max_memory: 3000,
        max_body_size: 4096,
        ..CaptureConfig::default()
    });
    let mut mem_ids = Vec::new();
    for i in 0..6 {
        let id = mem_store
            .insert(make_entry(
                "mem.test",
                &format!("https://mem.test/{i}"),
                "GET",
                200,
                vec![b'x'; 1024],
            ))
            .unwrap();
        mem_ids.push(id);
        let st = mem_store.state();
        assert!(
            st.memory_bytes <= st.max_memory,
            "memory_bytes {} exceeded max_memory {} after insert {i}",
            st.memory_bytes,
            st.max_memory
        );
    }
    let st = mem_store.state();
    assert!(st.evicted_count >= 3, "expected memory eviction: {st:?}");
    assert!(mem_store.get(mem_ids[0]).is_none());
    assert!(mem_store.get(*mem_ids.last().unwrap()).is_some());
}

#[test]
fn concurrent_inserts_assign_ids_in_admission_order() {
    use std::sync::mpsc;

    // Truncating the excess frame releases its payload during preparation. Pause
    // there so the other writer can insert and a reader can take a cursor.
    struct Gate {
        ready: mpsc::Sender<()>,
        resume: mpsc::Receiver<()>,
    }

    impl AsRef<[u8]> for Gate {
        fn as_ref(&self) -> &[u8] {
            b"payload"
        }
    }

    impl Drop for Gate {
        fn drop(&mut self) {
            let _ = self.ready.send(());
            let _ = self.resume.recv();
        }
    }

    let store = CaptureStore::new(CaptureConfig {
        max_ws_frames: 0,
        ..CaptureConfig::default()
    });
    let mut events = store.subscribe();
    let (first, second) = std::thread::scope(|scope| {
        let (ready, paused) = mpsc::channel();
        let (release, resume) = mpsc::channel();
        let mut slow = make_entry("slow.test", "/", "GET", 200, vec![]);
        slow.ws_frames.push(CapturedWsFrame {
            direction: WsDirection::Send,
            opcode: 1,
            fin: true,
            timestamp_unix_ms: 0,
            payload: Bytes::from_owner(Gate { ready, resume }),
            total_bytes: 7,
            truncated: false,
        });
        let delayed = scope.spawn(|| store.insert(slow).unwrap());
        paused.recv().unwrap();
        let first = store
            .insert(make_entry("fast.test", "/", "GET", 200, vec![]))
            .unwrap();
        assert_eq!(store.query(&CaptureFilter::default())[0].id, first);
        release.send(()).unwrap();
        (first, delayed.join().unwrap())
    });

    assert!(first < second);
    assert_eq!(events.try_recv().unwrap().summary().id, first);
    assert_eq!(events.try_recv().unwrap().summary().id, second);
    let page = store.query(&CaptureFilter {
        since_id: Some(first),
        ..CaptureFilter::default()
    });
    assert_eq!(page.len(), 1);
    assert_eq!(page[0].id, second);
    assert_eq!(store.get(first).unwrap().host, "fast.test");
    assert!(
        store.update_entry(second, CaptureUpdateKind::Updated, |entry| {
            entry.id = first;
            entry.response_status = Some(204);
        })
    );
    assert_eq!(events.try_recv().unwrap().summary().id, second);
    assert_eq!(store.get(second).unwrap().response_status, Some(204));
    assert!(store.remove(first));
    assert_eq!(store.get(second).unwrap().host, "slow.test");
}

#[test]
fn storage_redaction_body_truncation_pause_resume_and_broadcast_events() {
    let store = CaptureStore::new(CaptureConfig {
        recording: true,
        max_entries: 16,
        max_memory: 1024 * 1024,
        max_body_size: 10,
        max_ws_frames: 2,
        max_ws_frame_bytes: 4,
        redact_headers: vec!["Authorization".to_owned(), "X-Api-Key".to_owned()],
        ..CaptureConfig::default()
    });
    let mut rx = store.subscribe();

    let mut entry = make_entry(
        "auth.test",
        "https://auth.test/login",
        "POST",
        200,
        b"0123456789ABCDEF".to_vec(),
    );
    entry.status = CaptureStatus::Pending;
    entry.request_headers = vec![
        ("authorization".to_owned(), "Bearer top-secret".to_owned()),
        ("x-api-key".to_owned(), "key-123".to_owned()),
        ("user-agent".to_owned(), "mahoro-test".to_owned()),
    ];

    let id = store.insert(entry).unwrap();
    let stored = store.get(id).unwrap();
    assert_eq!(stored.request_headers[0].1, REDACTED_VALUE);
    assert_eq!(stored.request_headers[1].1, REDACTED_VALUE);
    assert_eq!(stored.request_headers[2].1, "mahoro-test");
    assert!(stored.response_body.truncated);
    assert_eq!(stored.response_body.data.as_ref(), b"0123456789");
    assert_eq!(stored.response_body.total_bytes, 16);

    let ev1 = rx.try_recv().unwrap();
    assert!(matches!(ev1, CaptureEvent::Started(s) if s.id == id));

    // Append WebSocket frames beyond `max_ws_frames = 2` and `max_ws_frame_bytes = 4`.
    for i in 0..3 {
        assert!(store.append_ws_frame(
            id,
            CapturedWsFrame {
                direction: WsDirection::Send,
                opcode: 1,
                fin: true,
                timestamp_unix_ms: 1000 + i,
                payload: Bytes::from_static(b"hello-world"),
                total_bytes: 11,
                truncated: false,
            },
        ));
    }
    let stored = store.get(id).unwrap();
    assert_eq!(stored.ws_frames.len(), 2);
    assert_eq!(stored.ws_frames_dropped, 1);
    assert!(stored.ws_frames[0].truncated);
    assert_eq!(stored.ws_frames[0].payload.as_ref(), b"hell");

    assert!(store.update_entry(id, CaptureUpdateKind::Completed, |e| {
        e.status = CaptureStatus::Completed;
    }));
    // Drain Updated events and verify final Completed event.
    let mut saw_completed = false;
    while let Ok(ev) = rx.try_recv() {
        if matches!(ev, CaptureEvent::Completed(s) if s.id == id) {
            saw_completed = true;
        }
    }
    assert!(saw_completed);

    // Pausing recording drops new entries cleanly while preserving existing entries.
    assert!(!store.set_recording(false));
    assert!(
        store
            .insert(make_entry(
                "auth.test",
                "https://auth.test/ignored",
                "GET",
                200,
                vec![]
            ))
            .is_none()
    );
    assert_eq!(store.state().entry_count, 1);
    assert!(store.get(id).is_some());

    // Resuming accepts new entries again.
    assert!(store.set_recording(true));
    assert!(
        store
            .insert(make_entry(
                "auth.test",
                "https://auth.test/resumed",
                "GET",
                200,
                vec![]
            ))
            .is_some()
    );
    assert_eq!(store.state().entry_count, 2);
}

#[test]
fn filter_engine_matches_host_method_status_content_type_pagination_and_gzipped_full_text() {
    let store = CaptureStore::new(CaptureConfig::default());

    let mut gz = GzEncoder::new(Vec::new(), Compression::default());
    gz.write_all(br#"{"secret_phrase":"golden-needle","ok":true}"#)
        .unwrap();
    let gz_bytes = gz.finish().unwrap();

    let mut e1 = make_entry(
        "api.example.com",
        "https://api.example.com/v1/users?active=1",
        "GET",
        200,
        gz_bytes,
    );
    e1.response_body.content_encoding = Some("gzip".to_owned());
    e1.request_headers
        .push(("X-Trace-Id".to_owned(), "trace-alpha".to_owned()));
    let id1 = store.insert(e1).unwrap();

    let mut e2 = make_entry(
        "ads.example.com",
        "https://ads.example.com/pixel.gif",
        "GET",
        200,
        b"GIF89a".to_vec(),
    );
    e2.response_body.content_type = Some("image/gif".to_owned());
    e2.short_circuited = true;
    e2.status = CaptureStatus::ShortCircuited;
    e2.rule_tags = vec!["adblock".to_owned()];
    let id2 = store.insert(e2).unwrap();

    let e3 = make_entry(
        "other.org",
        "https://other.org/submit",
        "POST",
        404,
        b"not found".to_vec(),
    );
    let id3 = store.insert(e3).unwrap();

    // Host suffix matching (`example.com` matches both `api.example.com` and `ads.example.com`).
    let res = store.query(&CaptureFilter {
        host: Some("example.com".to_owned()),
        ..CaptureFilter::default()
    });
    assert_eq!(res.iter().map(|s| s.id).collect::<Vec<_>>(), vec![id1, id2]);

    // Method + status class filter.
    let res = store.query(&CaptureFilter {
        method: Some("post".to_owned()),
        status: Some(StatusFilter::parse("4xx").unwrap()),
        ..CaptureFilter::default()
    });
    assert_eq!(res.iter().map(|s| s.id).collect::<Vec<_>>(), vec![id3]);

    // Short-circuited + content-type filter.
    let res = store.query(&CaptureFilter {
        short_circuited: Some(true),
        content_type: Some("image/gif".to_owned()),
        ..CaptureFilter::default()
    });
    assert_eq!(res.iter().map(|s| s.id).collect::<Vec<_>>(), vec![id2]);

    // URL regex filter.
    let res = store.query(&CaptureFilter {
        url: Some(UrlFilter::parse(r"/v\d+/users")),
        ..CaptureFilter::default()
    });
    assert_eq!(res.iter().map(|s| s.id).collect::<Vec<_>>(), vec![id1]);

    // Full-text `q` search across gzipped JSON response body.
    let res = store.query(&CaptureFilter {
        q: Some("GOLDEN-NEEDLE".to_owned()),
        ..CaptureFilter::default()
    });
    assert_eq!(res.iter().map(|s| s.id).collect::<Vec<_>>(), vec![id1]);

    // Full-text `q` search across request headers.
    let res = store.query(&CaptureFilter {
        q: Some("trace-alpha".to_owned()),
        ..CaptureFilter::default()
    });
    assert_eq!(res.iter().map(|s| s.id).collect::<Vec<_>>(), vec![id1]);

    // Pagination via `since_id`, `before_id`, and `limit`.
    let res = store.query(&CaptureFilter {
        since_id: Some(id1),
        before_id: Some(id3),
        ..CaptureFilter::default()
    });
    assert_eq!(res.iter().map(|s| s.id).collect::<Vec<_>>(), vec![id2]);

    let res = store.query(&CaptureFilter {
        limit: Some(2),
        ..CaptureFilter::default()
    });
    assert_eq!(res.iter().map(|s| s.id).collect::<Vec<_>>(), vec![id1, id2]);

    // `should_capture` honors `include_plaintext` and `hostname_matcher`.
    let matcher =
        Arc::new(HostPortMatcher::new(&["*.example.com", "-skip.example.com"], &["*"]).unwrap());
    let scoped = CaptureStore::new(CaptureConfig {
        include_plaintext: false,
        hostname_matcher: Some(matcher),
        ..CaptureConfig::default()
    });
    assert!(scoped.should_capture("api.example.com", None, 443, true));
    assert!(!scoped.should_capture("api.example.com", None, 80, false));
    assert!(!scoped.should_capture("skip.example.com", None, 443, true));
}
