//! The top-level TUN listener, recreated as `listener.ReCreateTun` does.

#[cfg(target_os = "linux")]
mod resolved_dns;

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
use mahoro_net::interfaces::{
    auto_detect::InterfaceMonitor,
    auto_route::{TunRouteIndices, TunRouteMode, TunRouteOptions, TunRouteTable, TunRoutes},
};
#[cfg(target_os = "linux")]
use resolved_dns::ResolvedDns;
use tokio::sync::watch;

use super::Live;

/// How long a forwarded echo request waits for its reply by default.
const ICMP_TIMEOUT: Duration = Duration::from_secs(10);

/// The running TUN listener and the configuration it was last asked for.
#[derive(Default)]
pub(super) struct TunSlot {
    /// `LastTunConf`: the sorted configuration and interface address, disabled after a failed start.
    last: Option<(RawTun, String)>,
    #[cfg(target_os = "linux")]
    routing: Option<TunRouting>,
    #[cfg(target_os = "linux")]
    interface_monitor: Option<InterfaceMonitor>,
    listener: Option<TunListener>,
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
        let options = listener_options(tun, inet4)?;
        let active = live.clone();
        let listener = TunListener::start(
            &options,
            Arc::new(move || active.borrow().running.tunnel.clone()),
        )?;
        #[cfg(target_os = "linux")]
        {
            let monitor = if tun.auto_route || tun.auto_detect_interface {
                let active = live.clone();
                let notify = move |name: Option<&str>| {
                    let live = active.borrow();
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
                let monitor = match InterfaceMonitor::start(
                    listener.name().to_owned(),
                    tun.auto_detect_interface,
                    notify,
                )
                .await
                {
                    Ok(monitor) => monitor,
                    Err(error) => {
                        listener.close().await;
                        return Err(format!("start NetworkUpdateMonitor: {error}"));
                    }
                };
                Some(monitor)
            } else {
                None
            };
            match TunRouting::start(&listener, &options, tun) {
                Ok(routing) => self.routing = Some(routing),
                Err(error) => {
                    if let Some(monitor) = monitor {
                        monitor.close().await;
                    }
                    listener.close().await;
                    return Err(format!("configure tun interface: {error}"));
                }
            }
            self.interface_monitor = monitor;
        }
        if !tun.auto_detect_interface {
            live.borrow().running.tunnel.resolver().reset_connections();
        }
        let address = format!(
            "{}({},{}), mtu: {}, auto route: {}, auto redir: {}, ip stack: {}, dns mode: {}",
            listener.name(),
            go_list(&options.inet4_address),
            go_list(&options.inet6_address),
            options.mtu,
            tun.auto_route,
            tun.auto_redirect,
            tun.stack_name(),
            tun.dns_mode,
        );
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
        if let Some(routing) = self.routing.take() {
            routing.close();
        }
        #[cfg(target_os = "linux")]
        if let Some(monitor) = self.interface_monitor.take() {
            monitor.close().await;
        }
        if let Some(listener) = self.listener.take() {
            listener.close().await;
        }
    }
}

#[cfg(target_os = "linux")]
struct TunRouting {
    dns: Option<ResolvedDns>,
    routes: Option<TunRoutes>,
}

#[cfg(target_os = "linux")]
impl TunRouting {
    fn start(listener: &TunListener, options: &TunOptions, tun: &RawTun) -> std::io::Result<Self> {
        let routes = if tun.auto_route || !options.inet6_address.is_empty() {
            Some(Self::install_routes(listener, options, tun)?)
        } else {
            None
        };
        let dns = ResolvedDns::apply(
            listener.name(),
            &tun.dns_mode,
            tun.auto_route,
            &options.inet4_address,
            &options.inet6_address,
        )
        .map_err(|error| std::io::Error::other(format!("set search domain: {error}")))?;
        Ok(Self { dns, routes })
    }

    fn install_routes(
        listener: &TunListener,
        options: &TunOptions,
        tun: &RawTun,
    ) -> std::io::Result<TunRoutes> {
        let mode = if tun.auto_route {
            TunRouteMode::Automatic {
                indices: TunRouteIndices::new(tun.iproute2_table_index, tun.iproute2_rule_index)?,
                strict: tun.strict_route,
            }
        } else {
            TunRouteMode::ManualIpv6 {
                table: TunRouteTable::new(tun.iproute2_table_index)?,
            }
        };
        let include = route_prefixes([
            &tun.route_address,
            &tun.inet4_route_address,
            &tun.inet6_route_address,
        ])?;
        let exclude = route_prefixes([
            &tun.route_exclude_address,
            &tun.inet4_route_exclude_address,
            &tun.inet6_route_exclude_address,
        ])?;
        TunRoutes::install(
            listener.index(),
            listener.name(),
            &options.inet4_address,
            &options.inet6_address,
            TunRouteOptions {
                mode,
                include: &include,
                exclude: &exclude,
            },
        )
    }

    fn close(self) {
        drop(self.dns);
        if let Some(routes) = self.routes
            && let Err(error) = routes.close()
        {
            crate::log_line(
                LogLevel::Warning.as_str(),
                &format!("[TUN] clean up policy routing: {error}"),
            );
        }
    }
}

#[cfg(target_os = "linux")]
fn route_prefixes(fields: [&[String]; 3]) -> std::io::Result<Vec<IpNet>> {
    fields
        .into_iter()
        .flatten()
        .filter(|prefix| !prefix.is_empty())
        .map(|prefix| {
            prefix
                .parse()
                .map_err(|error| std::io::Error::new(std::io::ErrorKind::InvalidInput, error))
        })
        .collect()
}

fn listener_options(tun: &RawTun, inet4: &str) -> Result<TunOptions, String> {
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
    Ok(TunOptions {
        device,
        mtu,
        gso: tun.gso,
        inet4_address,
        inet6_address,
        dns_hijack,
        disable_icmp_forwarding: tun.disable_icmp_forwarding,
        icmp_timeout,
        congestion: None,
    })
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

/// Validates Linux policy indices before the daemon can install its TUN routes.
#[cfg(target_os = "linux")]
pub(crate) fn validate_route_indices(tun: &RawTun) -> Result<(), String> {
    if !tun.enable {
        return Ok(());
    }
    if tun.auto_route {
        TunRouteIndices::new(tun.iproute2_table_index, tun.iproute2_rule_index)
            .map_err(|error| error.to_string())?;
    } else if !tun.inet6_address.is_empty() {
        TunRouteTable::new(tun.iproute2_table_index).map_err(|error| error.to_string())?;
    }
    Ok(())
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
    #[cfg(target_os = "linux")]
    validate_route_indices(tun)?;
    let unsupported = [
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
    if let Some((key, _)) = unsupported.iter().find(|(_, set)| *set) {
        return Err(format!("TUN {key} is unavailable"));
    }
    #[cfg(target_os = "linux")]
    if tun.auto_route {
        let custom_routes = [
            ("route-address-set", !tun.route_address_set.is_empty()),
            (
                "route-exclude-address-set",
                !tun.route_exclude_address_set.is_empty(),
            ),
            ("include-interface", !tun.include_interface.is_empty()),
            ("exclude-interface", !tun.exclude_interface.is_empty()),
            ("include-uid", !tun.include_uid.is_empty()),
            ("exclude-uid", !tun.exclude_uid.is_empty()),
            ("exclude-src-port", !tun.exclude_src_port.is_empty()),
            ("exclude-dst-port", !tun.exclude_dst_port.is_empty()),
            ("loopback-address", !tun.loopback_address.is_empty()),
        ];
        if let Some((key, _)) = custom_routes.iter().find(|(_, set)| *set) {
            return Err(format!("TUN {key} is unavailable"));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_route_policy_and_manual_tun_are_served() {
        let tun = RawTun {
            enable: true,
            ..RawTun::default()
        };
        if cfg!(target_os = "linux") {
            assert_eq!(ensure_supported(&tun), Ok(()));
            let strict = RawTun {
                strict_route: true,
                ..tun.clone()
            };
            assert_eq!(ensure_supported(&strict), Ok(()));
            let exclude_interface = RawTun {
                exclude_interface: vec!["spare0".to_owned()],
                ..strict
            };
            assert_eq!(
                ensure_supported(&exclude_interface).unwrap_err(),
                "TUN exclude-interface is unavailable"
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
