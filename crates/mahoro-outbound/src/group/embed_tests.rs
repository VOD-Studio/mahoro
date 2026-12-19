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
