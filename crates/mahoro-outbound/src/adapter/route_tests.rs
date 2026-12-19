use super::*;
use crate::group::{GroupMeta, UrlTestGroup};
use crate::outbound::DirectAdapter;
use mahoro_dns::resolver::ResolverConfig;
use mahoro_net::dialer::DialOptions;
use tokio::time::{sleep, timeout};
use tokio_util::sync::CancellationToken;

#[tokio::test(start_paused = true)]
async fn manual_and_health_results_refresh_once_at_cache_expiry_even_for_namesakes() {
    let ctx = DialContext::new(
        Arc::new(Dialer::new(DialOptions::default())),
        Arc::new(DnsResolver::new(ResolverConfig::default())),
    );
    let url = "http://health.invalid/check";
    let a: Arc<dyn ProxyAdapter> = Arc::new(DirectAdapter::new());
    let b: Arc<dyn ProxyAdapter> = Arc::new(DirectAdapter::new());
    let group = UrlTestGroup::new(
        "auto".into(),
        vec![a.clone(), b.clone()],
        url.into(),
        0,
        Duration::ZERO,
        GroupMeta::default(),
    )
    .unwrap();
    a.delay_store().unwrap().push_probe(url, 5, 5);
    b.delay_store().unwrap().push_probe(url, 8, 8);
    let mut updates = group.route_updates().unwrap();
    let selected = || group.unwrap_member(&Metadata::default()).unwrap();
    assert!(Arc::ptr_eq(&a, &selected()));
    let drive = group.watch_route_health().unwrap();
    let observe = async {
        sleep(Duration::from_secs(7)).await;
        let cancel = CancellationToken::new();
        let result =
            url_test_delay_expected_cancellable(&*a, &ctx, url, Duration::ZERO, &[], &cancel);
        assert_eq!(result.await.unwrap_err().kind(), io::ErrorKind::TimedOut);
        sleep(Duration::from_secs(2)).await;
        assert!(Arc::ptr_eq(&a, &selected()));
        assert!(!updates.has_changed().unwrap());
        timeout(Duration::from_secs(2), updates.changed())
            .await
            .unwrap()
            .unwrap();
        assert!(Arc::ptr_eq(&b, &selected()));

        // 没有新样本时，旧批次不能续期；空闲后收到下一批应立即完成选择。
        a.delay_store().unwrap().push_probe(url, 30, 30);
        sleep(Duration::from_secs(22)).await;
        assert!(!updates.has_changed().unwrap());
        assert!(!url_test_health(&*b, &ctx, url, Duration::ZERO, &[]).await);
        timeout(Duration::from_millis(10), updates.changed())
            .await
            .unwrap()
            .unwrap();
        assert!(Arc::ptr_eq(&a, &selected()));
    };
    tokio::select! {
        () = drive => panic!("route driver stopped while the group is live"),
        () = observe => {}
    }
}
