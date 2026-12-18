#![cfg(all(native_tailscale, feature = "embed", not(target_env = "ohos")))]

use std::io;
use std::sync::Arc;
use std::time::Duration;

use futures_util::StreamExt;
use mahoro_common::metadata::Metadata;
use mahoro_dns::resolver::{DnsResolver, ResolverConfig};
use mahoro_net::dialer::Dialer;
use mahoro_outbound::adapter::{DialContext, TailscaleLogin};
use mahoro_outbound::outbound::parse_proxy_at;
use mahoro_outbound::tailscale_network::{
    ManualLinkMonitor, TailscaleNetwork, set_tailscale_network_provider,
};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpListener;
use tokio::sync::mpsc;
use tokio::time::{advance, pause, resume, timeout};

// 进程级工厂独占一个测试进程。只在回环地址接收 /key，不连接真实控制端。
#[tokio::test]
async fn tailscale_login_shares_the_dial_generation_and_survives_a_caller_timeout() {
    // 仅为回环测试子进程确认实验性依赖，不改变宿主进程和生产环境的门槛。
    const OPT_IN: &str = "this_is_unstable_software";
    if std::env::var("TS_RS_EXPERIMENT").as_deref() != Ok(OPT_IN) {
        let result = std::process::Command::new(std::env::current_exe().unwrap())
            .env("TS_RS_EXPERIMENT", OPT_IN)
            .args([
                "--exact",
                "tailscale_login_shares_the_dial_generation_and_survives_a_caller_timeout",
            ])
            .status()
            .unwrap();
        assert!(result.success());
        return;
    }
    timeout(Duration::from_secs(20), async {
        let control = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let home = tempfile::tempdir().unwrap();
        let config = mahoro_common::yaml::from_str(&format!(
            "name: test\ntype: tailscale\ncontrol-url: http://{}",
            control.local_addr().unwrap()
        ))
        .unwrap();
        let ctx = DialContext::new(
            Arc::new(Dialer::default()),
            Arc::new(DnsResolver::new(ResolverConfig::default())),
        );
        let (devices, mut created) = mpsc::unbounded_channel();
        let (snapshots, mut refreshed) = mpsc::unbounded_channel();
        let old = set_tailscale_network_provider(Some(Arc::new(move || {
            let (monitor, trigger) = ManualLinkMonitor::with_settle(Duration::from_millis(1));
            devices.send(trigger).unwrap();
            let snapshots = snapshots.clone();
            Ok(TailscaleNetwork {
                monitor: Arc::new(monitor),
                interface_addrs: Arc::new(move || {
                    let _ = snapshots.send(());
                    Ok(Vec::new())
                }),
            })
        })));
        let proxy = parse_proxy_at(&config, home.path()).unwrap();
        assert!(created.is_empty());
        assert!(!home.path().join("tailscale").exists());

        let target = Metadata {
            dst_ip: Some("100.64.0.9".parse().unwrap()),
            dst_port: 443,
            ..Metadata::default()
        };
        let mut dial = proxy.dial_tcp(&target, &ctx);
        // 控制端先建立等待升级到 TS2021 的连接，再用另一条 HTTP 连接读取 /key。
        let (_upgrade, socket) = tokio::select! {
            result = async {
                let (upgrade, _) = control.accept().await.unwrap();
                let (key, _) = control.accept().await.unwrap();
                (upgrade, key)
            } => result,
            _ = &mut dial => panic!("dial must wait for registration"),
        };
        let mut socket = BufReader::new(socket);
        let mut request = String::new();
        socket.read_line(&mut request).await.unwrap();
        assert!(request.starts_with("GET /key?"));
        let mut events = tokio::select! {
            events = proxy.watch_tailscale_login(&ctx) => events.unwrap(),
            _ = &mut dial => panic!("registration is still pending"),
        };
        assert_eq!(
            events.next().await.unwrap().unwrap(),
            TailscaleLogin::Pending
        );
        drop(dial);
        let trigger = created.recv().await.unwrap();
        timeout(Duration::from_secs(2), refreshed.recv())
            .await
            .expect("initial snapshot")
            .unwrap();
        assert!(trigger.trigger());
        timeout(Duration::from_secs(2), refreshed.recv())
            .await
            .expect("link refresh")
            .unwrap();

        pause();
        let mut click = proxy.tailscale_login(&ctx);
        assert!(futures_util::poll!(&mut click).is_pending());
        advance(Duration::from_secs(8)).await;
        assert_eq!(click.await.unwrap(), TailscaleLogin::Pending);
        resume();
        assert!(created.is_empty());
        socket
            .write_all(b"HTTP/1.1 403 Forbidden\r\nContent-Length: 6\r\n\r\nsecret")
            .await
            .unwrap();
        let err = timeout(Duration::from_secs(2), events.next())
            .await
            .expect("registration failure")
            .unwrap()
            .unwrap_err();
        assert!(!format!("{err:?}").contains("secret"));
        assert!(events.next().await.is_none());

        // 上一次失败后重新注册，用新的宿主工厂；工厂错误不能退回系统接口枚举。
        set_tailscale_network_provider(Some(Arc::new(|| {
            set_tailscale_network_provider(None);
            Err(io::ErrorKind::PermissionDenied.into())
        })));
        // 无下一次拨号也不能让失败节点保留平台回调。
        assert!(
            timeout(Duration::from_secs(2), refreshed.recv())
                .await
                .expect("failed node retained its snapshot source")
                .is_none()
        );
        assert_eq!(
            proxy.tailscale_login(&ctx).await.unwrap_err().kind(),
            io::ErrorKind::PermissionDenied
        );
        assert!(set_tailscale_network_provider(old).is_none());
    })
    .await
    .unwrap();
}
