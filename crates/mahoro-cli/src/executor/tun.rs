//! The top-level TUN listener, recreated as `listener.ReCreateTun` does.

use std::sync::Arc;
use std::time::Duration;

use ipnet::IpNet;
use mahoro_common::constant::LogLevel;
use mahoro_core::config::{
    DEFAULT_TUN_DEVICE, DEFAULT_TUN_MTU, RawConfig, RawTun, check_dns_mode, parse_dns_hijack,
    tun_inet4_address,
};
use mahoro_inbound::tun::{TunListener, TunOptions};
#[cfg(target_os = "linux")]
use mahoro_net::interfaces::auto_detect::InterfaceMonitor;
use tokio::sync::watch;

use super::Live;

/// How long a forwarded echo request waits for its reply by default.
const ICMP_TIMEOUT: Duration = Duration::from_secs(10);

/// The running TUN listener and the configuration it was last asked for.
#[derive(Default)]
pub(super) struct TunSlot {
    /// `LastTunConf`: the sorted configuration and interface address, disabled after a failed start.
    last: Option<(RawTun, String)>,
    listener: Option<TunListener>,
    #[cfg(target_os = "linux")]
    interface_monitor: Option<InterfaceMonitor>,
}

impl TunSlot {
    /// Starts, restarts or stops the listener for `raw`. An unchanged configuration leaves the
    /// running listener alone; a failed start is logged and leaves TUN disabled.
    pub(super) async fn update(&mut self, raw: &RawConfig, live: watch::Receiver<Arc<Live>>) {
        let mut tun = raw.tun.sorted();
        let inet4 = tun_inet4_address(&raw.dns.fake_ip_range);
        if self
            .last
            .as_ref()
            .is_some_and(|(last, address)| *last == tun && *address == inet4)
        {
            return;
        }
        self.close().await;
        if tun.enable {
            match self.start(&tun, &inet4, live).await {
                Ok((listener, address)) => {
                    log(
                        raw,
                        LogLevel::Info,
                        &format!("[TUN] Tun adapter listening at: {address}"),
                    );
                    self.listener = Some(listener);
                }
                Err(error) => {
                    log(
                        raw,
                        LogLevel::Error,
                        &format!("Start TUN listening error: {error}"),
                    );
                    tun.enable = false;
                }
            }
        }
        self.last = Some((tun, inet4));
    }

    async fn start(
        &mut self,
        tun: &RawTun,
        inet4: &str,
        live: watch::Receiver<Arc<Live>>,
    ) -> Result<(TunListener, String), String> {
        let (listener, address) = start(tun, inet4, live.clone())?;
        #[cfg(target_os = "linux")]
        if tun.auto_detect_interface {
            let notify = move |name: Option<&str>| {
                let live = live.borrow();
                let (level, message) = if let Some(name) = name {
                    (
                        LogLevel::Warning,
                        format!("[TUN] default interface changed by monitor, => {name}"),
                    )
                } else {
                    (
                        LogLevel::Error,
                        "[TUN] default interface lost by monitor".to_owned(),
                    )
                };
                log(&live.running.raw, level, &message);
                live.running.tunnel.resolver().reset_connections();
            };
            match InterfaceMonitor::start(listener.name().to_owned(), notify).await {
                Ok(monitor) => self.interface_monitor = Some(monitor),
                Err(error) => {
                    listener.close().await;
                    return Err(format!("start NetworkUpdateMonitor: {error}"));
                }
            }
            return Ok((listener, address));
        }
        live.borrow().running.tunnel.resolver().reset_connections();
        Ok((listener, address))
    }

    /// The interface of the running listener.
    pub(super) fn device(&self) -> Option<String> {
        self.listener
            .as_ref()
            .map(|listener| listener.name().to_owned())
    }

    /// Stops the listener and removes its interface.
    pub(super) async fn close(&mut self) {
        #[cfg(target_os = "linux")]
        if let Some(monitor) = self.interface_monitor.take() {
            monitor.close().await;
        }
        if let Some(listener) = self.listener.take() {
            listener.close().await;
        }
    }
}

fn start(
    tun: &RawTun,
    inet4: &str,
    live: watch::Receiver<Arc<Live>>,
) -> Result<(TunListener, String), String> {
    check_dns_mode(&tun.dns_mode)?;
    let dns_hijack = parse_dns_hijack(&tun.dns_hijack)?;
    let inet4_address: Vec<IpNet> = vec![inet4.parse().map_err(|error| format!("{error}"))?];
    let inet6_address = tun
        .inet6_address
        .iter()
        .map(|prefix| {
            prefix
                .parse::<IpNet>()
                .map_err(|_| format!("netip.ParsePrefix({prefix:?}): invalid prefix"))
        })
        .collect::<Result<Vec<_>, _>>()?;
    let device = if tun.device.is_empty() {
        DEFAULT_TUN_DEVICE.to_owned()
    } else {
        tun.device.clone()
    };
    let mtu = if tun.mtu == 0 {
        DEFAULT_TUN_MTU
    } else {
        tun.mtu
    };
    let icmp_timeout = u64::try_from(tun.icmp_timeout)
        .ok()
        .filter(|seconds| *seconds != 0)
        .map_or(ICMP_TIMEOUT, Duration::from_secs);
    let options = TunOptions {
        device,
        mtu,
        gso: tun.gso,
        inet4_address,
        inet6_address,
        dns_hijack,
        disable_icmp_forwarding: tun.disable_icmp_forwarding,
        icmp_timeout,
        congestion: None,
    };
    let listener = TunListener::start(
        &options,
        Arc::new(move || live.borrow().running.tunnel.clone()),
    )?;
    let address = format!(
        "{}({},{}), mtu: {mtu}, auto route: {}, auto redir: {}, ip stack: {}, dns mode: {}",
        listener.name(),
        go_list(&options.inet4_address),
        go_list(&options.inet6_address),
        tun.auto_route,
        tun.auto_redirect,
        tun.stack_name(),
        tun.dns_mode,
    );
    Ok((listener, address))
}

/// Formats prefixes as Go's `%s` formats a slice: in brackets, separated by spaces.
fn go_list(prefixes: &[IpNet]) -> String {
    let items: Vec<_> = prefixes.iter().map(ToString::to_string).collect();
    format!("[{}]", items.join(" "))
}

fn log(raw: &RawConfig, level: LogLevel, message: &str) {
    if level as u8 >= raw.log_level as u8 {
        crate::log_line(level.as_str(), message);
    }
}

/// Checks the TUN options this build serves. Each one it does not ends in "is unavailable" so
/// the Front Door hands the configuration to mihomo.
pub(crate) fn ensure_supported(tun: &RawTun) -> Result<(), String> {
    if !tun.enable {
        return Ok(());
    }
    if !cfg!(target_os = "linux") {
        return Err("TUN is unavailable on this platform".to_owned());
    }
    let unsupported = [
        ("auto-route", tun.auto_route),
        ("auto-redirect", tun.auto_redirect),
        ("file-descriptor", tun.file_descriptor != 0),
        (
            "congestion-controller",
            !tun.congestion_controller.is_empty(),
        ),
        ("include-uid-range", !tun.include_uid_range.is_empty()),
        ("exclude-uid-range", !tun.exclude_uid_range.is_empty()),
        (
            "exclude-src-port-range",
            !tun.exclude_src_port_range.is_empty(),
        ),
        (
            "exclude-dst-port-range",
            !tun.exclude_dst_port_range.is_empty(),
        ),
        ("include-mac-address", !tun.include_mac_address.is_empty()),
        ("exclude-mac-address", !tun.exclude_mac_address.is_empty()),
    ];
    match unsupported.iter().find(|(_, set)| *set) {
        Some((key, _)) => Err(format!("TUN {key} is unavailable")),
        None => Ok(()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tun_without_automatic_routes_is_served() {
        let tun = RawTun {
            enable: true,
            ..RawTun::default()
        };
        if cfg!(target_os = "linux") {
            assert_eq!(
                ensure_supported(&tun).unwrap_err(),
                "TUN auto-route is unavailable"
            );
            let plain = RawTun {
                auto_route: false,
                auto_detect_interface: false,
                ..tun.clone()
            };
            assert_eq!(ensure_supported(&plain), Ok(()));
            let detect = RawTun {
                auto_detect_interface: true,
                ..plain
            };
            assert_eq!(ensure_supported(&detect), Ok(()));
        }
        assert_eq!(ensure_supported(&RawTun::default()), Ok(()));
    }

    #[test]
    fn addresses_print_as_go_slices() {
        let prefixes: Vec<IpNet> = vec!["198.18.0.1/30".parse().unwrap()];
        assert_eq!(go_list(&prefixes), "[198.18.0.1/30]");
        assert_eq!(go_list(&[]), "[]");
    }
}
