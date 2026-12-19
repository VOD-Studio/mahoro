use super::*;
use crate::outbound::{DirectAdapter, RejectAdapter};

#[derive(Default)]
struct Source(RwLock<ProxySnapshot>);

impl ProxySource for Source {
    fn proxies(&self) -> ProxySnapshot {
        self.0.read().unwrap().clone()
    }
}

impl Source {
    fn members(self: &Arc<Self>) -> GroupMembers {
        let mut members = GroupMembers::fixed(vec![Arc::new(DirectAdapter::new())]);
        members.sources.push(self.clone());
        members
    }
}

#[test]
fn restore_before_provider_initialization_does_not_probe_or_require_membership() {
    let source = Arc::new(Source::default());
    let selector =
        SelectorGroup::with_members("manual".into(), source.members(), None, GroupMeta::default());
    let fastest = UrlTestGroup::with_members(
        "auto".into(),
        source.members(),
        String::new(),
        0,
        DEFAULT_TEST_TIMEOUT,
        None,
        GroupMeta::default(),
    );
    let fallback = FallbackGroup::with_members(
        "backup".into(),
        source.members(),
        Vec::new(),
        None,
        GroupMeta::default(),
    );
    let groups: [&dyn ProxyAdapter; 3] = [&selector, &fastest, &fallback];
    for group in groups {
        assert_eq!(group.now().as_deref(), Some("DIRECT"));
        assert!(group.select("REJECT").is_err());
        group.restore_selection("REJECT").unwrap();
    }
    let late: Arc<dyn ProxyAdapter> = Arc::new(RejectAdapter::reject());
    assert!(late.restore_selection("DIRECT").is_err());
    *source.0.write().unwrap() = Arc::from([late.clone()]);
    for group in groups {
        assert_eq!(group.now().as_deref(), Some("REJECT"));
        assert!(group.select("missing").is_err());
        assert_eq!(group.now().as_deref(), Some("REJECT"));
        group.restore_selection("DIRECT").unwrap();
        assert_eq!(group.now().as_deref(), Some("DIRECT"));
        group.restore_selection("").unwrap();
    }
    assert_eq!(fastest.fixed().as_deref(), Some(""));
    assert_eq!(fallback.fixed().as_deref(), Some(""));
    assert!(late.delay_history().is_empty());
}

#[tokio::test(start_paused = true)]
async fn provider_replacement_keeps_cached_route_but_cannot_retain_a_retired_namesake() {
    let source = Arc::new(Source::default());
    let old: Arc<dyn ProxyAdapter> = Arc::new(RejectAdapter::reject());
    *source.0.write().unwrap() = Arc::from([old.clone()]);
    let group = UrlTestGroup::with_members(
        "auto".into(),
        source.members(),
        String::new(),
        0,
        DEFAULT_TEST_TIMEOUT,
        Some("REJECT"),
        GroupMeta::default(),
    );
    let mut updates = group.route_updates().unwrap();
    let mut drive = group.watch_route_health().unwrap();
    group.select("").unwrap();
    assert!(Arc::ptr_eq(&old, &group.current()));
    assert!(!updates.has_changed().unwrap());

    let replacement: Arc<dyn ProxyAdapter> = Arc::new(RejectAdapter::reject());
    *source.0.write().unwrap() = Arc::from([replacement.clone()]);
    group.refresh_route_members();
    assert!(futures_util::poll!(&mut drive).is_pending());
    tokio::time::advance(URL_TEST_CACHE_TTL - Duration::from_millis(1)).await;
    assert!(Arc::ptr_eq(&old, &group.current()));
    assert!(!updates.has_changed().unwrap());

    tokio::time::advance(Duration::from_millis(2)).await;
    assert!(futures_util::poll!(&mut drive).is_pending());
    assert!(updates.has_changed().unwrap());
    updates.borrow_and_update();
    assert_eq!(group.current().name(), "DIRECT");
    group.select("REJECT").unwrap();
    assert!(Arc::ptr_eq(&replacement, &group.current()));
    assert!(updates.has_changed().unwrap());
}

#[tokio::test]
async fn fallback_observes_real_changes_and_rebinds_health_across_same_name_replacement() {
    let source = Arc::new(Source::default());
    let first: Arc<dyn ProxyAdapter> = Arc::new(DirectAdapter::new());
    let other: Arc<dyn ProxyAdapter> = Arc::new(DirectAdapter::new());
    *source.0.write().unwrap() = Arc::from([first.clone(), other.clone()]);
    let mut members = source.members();
    members.configured = ProxySnapshot::default();
    let group = FallbackGroup::with_members(
        "backup".into(),
        members,
        vec![],
        None,
        GroupMeta::default(),
    );
    let mut updates = group.route_updates().unwrap();
    let mut drive = group.watch_route_health().unwrap();
    assert!(!updates.has_changed().unwrap());
    first.record_delay(0);
    assert!(Arc::ptr_eq(&other, &group.current()));
    assert!(updates.has_changed().unwrap());
    updates.borrow_and_update();

    let replacement: Arc<dyn ProxyAdapter> = Arc::new(DirectAdapter::new());
    *source.0.write().unwrap() = Arc::from([replacement.clone(), other.clone()]);
    group.refresh_route_members();
    assert!(futures_util::poll!(&mut drive).is_pending());
    assert!(updates.has_changed().unwrap());
    updates.borrow_and_update();
    assert!(Arc::ptr_eq(&replacement, &group.current()));
    replacement.record_delay(0);
    assert!(futures_util::poll!(&mut drive).is_pending());
    assert!(updates.has_changed().unwrap());
    updates.borrow_and_update();
    assert!(Arc::ptr_eq(&other, &group.current()));
    other.record_delay(15);
    assert!(futures_util::poll!(&mut drive).is_pending());
    assert!(!updates.has_changed().unwrap());
}
