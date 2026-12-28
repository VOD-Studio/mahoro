#![doc = include_str!("../README.md")]

extern crate ts_netstack_smoltcp as netstack;

use std::sync::Arc;

use kameo::message::Context;
use tokio::sync::Mutex;

use crate::{
    control_runner::ControlRunner, dataplane::DataplaneActor, env::RegForwarded,
    multiderp::Multiderp, netstack_actor::NetstackActor, peer_tracker::PeerTracker,
};

/// Control runner.
pub mod control_runner;
mod dataplane;
mod derp_latency;
mod direct;
mod disco;
mod env;
mod error;
mod kv;
mod multiderp;
mod netmon;
mod netstack_actor;
pub mod network;
mod packetfilter;
mod path_discoverer;
pub mod peer_tracker;
mod registry;
mod retained_bus;
mod route_updater;
pub mod routes;
mod src_filter;
mod stunner;
mod task;

pub(crate) use env::Env;
pub use error::{Error, ErrorKind};
pub use kameo::actor::{ActorRef, Spawn};
pub use registry::Registry;
pub use task::{ErasedTask, Task};

/// The runtime for a tailscale device.
pub struct Runtime {
    env: Env,
    _network: Option<network::Network>,
}

/// 控制端注册不代表可转发；收到本机节点映射后才进入 Running。
#[derive(Clone, PartialEq, Eq)]
pub enum DeviceState {
    /// 尚未取得控制端的注册结果。
    Connecting,
    /// 等待用户打开经过来源校验的授权链接。
    NeedsLogin(url::Url),
    /// 已登录，等待管理员批准设备。
    NeedsMachineAuth,
    /// 控制端已下发可用的本机节点映射。
    Running,
    /// 已有节点正在重建控制会话。
    Reauthenticating,
    /// 当前注册已失败，错误不得包含登录链接或凭据。
    Failed(std::io::ErrorKind),
    /// 本机节点过期，禁止继续转发。
    Expired,
}

#[derive(Clone)]
/// 单个设备的控制事件通道，生命周期覆盖控制连接重建。
pub struct Session {
    /// 注册与就绪状态。
    pub state: tokio::sync::watch::Sender<DeviceState>,
    /// 控制端请求的浏览器操作；清空后不再展示。
    pub browser: tokio::sync::watch::Sender<Option<url::Url>>,
    /// 最近一次控制端明确下发的 DNS 策略。
    pub dns: tokio::sync::watch::Sender<Option<ts_control::DnsConfig>>,
}

/// Configuration for starting a [`Runtime`].
pub struct Config {
    /// 将控制面变化传回本设备的订阅者。
    pub session: Session,
    /// 控制、探测及中继使用的宿主网络。
    pub underlay: ts_control::NetUnderlay,
    /// 在直连和 STUN 发包前绑定宿主网络。
    pub udp_binder: Option<Arc<dyn network::UdpSocketBinder>>,
    /// 由宿主提供网络变化，不要求沙箱进程自行读取 netlink。
    pub network: Option<network::Network>,
    /// 节点级路由策略与数据面安装结果。
    pub routes: routes::Routing,
    /// The control configuration to use.
    pub control_config: ts_control::Config,
    /// The auth key to use to connect to the control server.
    pub auth_key: Option<String>,
    /// The keys to use.
    pub keys: ts_keys::NodeState,
}

impl kameo::Actor for Runtime {
    type Error = Error;
    type Args = Config;

    async fn on_start(config: Config, slf: ActorRef<Self>) -> Result<Self, Self::Error> {
        let env = Env::new(
            config.keys,
            config.underlay,
            config.udp_binder,
            config.network.is_some(),
            config.routes,
        );

        env.bus.link(&slf).await;
        env.scheduler.link(&slf).await;
        env.registry.link(&slf).await;

        #[cfg(feature = "console")]
        {
            // Runs detached.
            if let Err(e) =
                kameo::console::serve((core::net::Ipv4Addr::new(127, 0, 0, 1), 9999)).await
            {
                tracing::error!(error = %e, "console died");
            };
        }

        DataplaneActor::supervise(&slf, env.clone()).spawn().await;

        let (netstack_id, netstack_up, netstack_down) = env
            .ask::<DataplaneActor, _>(None, dataplane::NewOverlayTransport, true)
            .await?;

        disco::Disco::supervise(&slf, env.clone()).spawn().await;

        Multiderp::supervise(&slf, env.clone()).spawn().await;
        // 平台订阅与运行中的设备同寿命，仅直连传输消费事件。重启工厂只存弱引用。
        direct::DirectActor::supervise_with(&slf, {
            let env = env.clone();
            let source = config
                .network
                .as_ref()
                .map(network::Network::restart_source);
            move || (env.clone(), source.as_ref().and_then(|get| get()))
        })
        .spawn()
        .await
        .wait_for_startup_result()
        .await?;

        route_updater::RouteUpdater::supervise(&slf, (env.clone(), netstack_id))
            .spawn()
            .await;
        packetfilter::PacketfilterUpdater::supervise(&slf, env.clone())
            .spawn()
            .await;
        stunner::Stunner::supervise(&slf, env.clone()).spawn().await;
        path_discoverer::PathDiscoverer::supervise(&slf, env.clone())
            .spawn()
            .await;

        // OHOS 的 target_os 也是 linux，但应用沙箱不能订阅 rtnetlink。
        if !env.host_network
            && !cfg!(target_env = "ohos")
            && let Some(mon) = ts_netmon::platform_mon()
        {
            netmon::NetmonActor::supervise(&slf, (env.clone(), Arc::new(mon)))
                .spawn()
                .await;
        }

        PeerTracker::supervise(&slf, env.clone()).spawn().await;

        NetstackActor::supervise(
            &slf,
            (
                env.clone(),
                netstack::netcore::Config {
                    tcp_buffer_size: 64 * 1024,
                    command_channel_capacity: Some(128),
                    ..Default::default()
                },
                netstack_id,
                netstack_up,
                Arc::new(Mutex::new(netstack_down)),
            ),
        )
        .spawn()
        .await;

        control_runner::DialerActor::supervise(&slf, env.clone())
            .spawn()
            .await;

        ControlRunner::supervise(
            &slf,
            control_runner::Params {
                config: config.control_config,
                auth_key: config.auth_key,
                session: config.session,
                env: env.clone(),
            },
        )
        // 注册拒绝、过期和不支持的锁定策略都是本代的终态，不在后台发起第二次登录。
        .restart_policy(kameo::supervision::RestartPolicy::Transient)
        .spawn()
        .await;

        // Actors we forward messages for:
        env.wait::<ControlRunner>(None).await?;
        env.wait::<NetstackActor>(None).await?;
        env.wait::<PeerTracker>(None).await?;

        Ok(Self {
            env,
            _network: config.network,
        })
    }
}

macro_rules! forward {
    ($actor:ty, $($msg:ty),* $(,)?) => {
        $(
            pub use $msg;

            impl kameo::message::Message<$msg> for Runtime {
                type Reply = RegForwarded<$actor, $msg>;

                async fn handle(
                    &mut self,
                    msg: $msg,
                    ctx: &mut Context<Self, Self::Reply>,
                ) -> RegForwarded<$actor, $msg> {
                    self.env.forward(ctx, None, msg).await
                }
            }
        )*
    };
}

forward!(NetstackActor, netstack_actor::GetChannel);
forward!(
    ControlRunner,
    control_runner::Ipv4,
    control_runner::Ipv6,
    control_runner::SelfNode,
    control_runner::AuthUrl,
);
forward!(
    PeerTracker,
    peer_tracker::PeerByName,
    peer_tracker::PeerByTailnetIp,
    peer_tracker::PeerByAcceptedRoute
);
