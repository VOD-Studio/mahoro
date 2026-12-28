//! 为每个嵌入式 Tailscale 节点提供独立的物理网络监听和地址来源。

use std::io;
use std::sync::{Arc, PoisonError, RwLock};

pub use tailscale::{
    DEBOUNCE_MAX_WAIT, DEBOUNCE_SETTLE, InterfaceAddr, InterfaceAddrSource, LinkChangeEvent,
    LinkMonitor, LinkMonitorHandle, ManualLinkMonitor, ManualTrigger, debounce,
};

pub struct TailscaleNetwork {
    pub monitor: Arc<dyn LinkMonitor>,
    /// 返回最新物理接口快照，不得包含 VPN 自身接口。读取失败时不回退到系统枚举。
    pub interface_addrs: InterfaceAddrSource,
}

pub type TailscaleNetworkProvider = dyn Fn() -> io::Result<TailscaleNetwork> + Send + Sync;

static PROVIDER: RwLock<Option<Arc<TailscaleNetworkProvider>>> = RwLock::new(None);

/// 注册进程级工厂，返回原注册。仅新建节点使用新工厂，释放旧节点时撤销其监听。
pub fn set_tailscale_network_provider(
    provider: Option<Arc<TailscaleNetworkProvider>>,
) -> Option<Arc<TailscaleNetworkProvider>> {
    let mut slot = PROVIDER.write().unwrap_or_else(PoisonError::into_inner);
    std::mem::replace(&mut *slot, provider)
}

pub(crate) fn configure(options: &mut tailscale::Config) -> io::Result<()> {
    let provider = PROVIDER
        .read()
        .unwrap_or_else(PoisonError::into_inner)
        .clone();
    if let Some(provider) = provider {
        let network = provider().map_err(|error| {
            io::Error::new(error.kind(), "cannot acquire Tailscale network provider")
        })?;
        options.network = Some(
            tailscale::Network::new(network.monitor, network.interface_addrs).map_err(|error| {
                io::Error::new(error.kind(), "cannot start Tailscale network monitor")
            })?,
        );
    } else if cfg!(target_env = "ohos") {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "Tailscale network provider is not installed",
        ));
    }
    Ok(())
}
