//! The top-level and named TUN listeners and their platform network state.

#[cfg(target_os = "macos")]
mod apple_dns;
#[cfg(target_os = "linux")]
mod nft;
#[cfg(any(target_os = "linux", target_os = "android"))]
mod redirect;
#[cfg(target_os = "linux")]
mod resolved_dns;
#[cfg(windows)]
mod windows;

use std::collections::HashMap;
use std::net::{IpAddr, Ipv6Addr};
#[cfg(any(target_os = "linux", target_os = "android"))]
use std::ops::RangeInclusive;
#[cfg(any(
    target_os = "linux",
    target_os = "android",
    target_os = "macos",
    target_os = "ios"
))]
use std::os::fd::{FromRawFd, OwnedFd, RawFd};
use std::sync::Arc;
use std::time::Duration;

use ipnet::IpNet;
use mahoro_api::RunningTunConfig;
use mahoro_common::constant::LogLevel;
#[cfg(any(target_os = "linux", target_os = "android"))]
use mahoro_common::structure::parse_go_uint32;
#[cfg(any(target_os = "linux", target_os = "android"))]
use mahoro_core::config::quote_diagnostic;
use mahoro_core::config::{
    DEFAULT_TUN_DEVICE, DEFAULT_TUN_MTU, NamedTunConfig, RawConfig, RawTun, check_dns_mode,
    parse_dns_hijack, tun_inet4_address,
};
#[cfg(any(target_os = "macos", target_os = "ios", windows))]
use mahoro_inbound::tun::InstalledRoutes as TunRouting;
use mahoro_inbound::tun::{Congestion, CurrentTunnel, TunListener, TunOptions, UdpSessions};
use mahoro_inbound::tunnel::TunnelRoute;
#[cfg(any(target_os = "linux", target_os = "android"))]
use mahoro_net::dialer::TunDialMark;
#[cfg(any(
    target_os = "linux",
    target_os = "android",
    target_os = "macos",
    target_os = "ios",
    windows
))]
use mahoro_net::interfaces::auto_detect::InterfaceMonitor;
#[cfg(any(target_os = "linux", target_os = "android"))]
use mahoro_net::interfaces::auto_route::{
    TunRedirectMarks, TunRouteIndices, TunRouteMode, TunRouteOptions, TunRouteTable, TunRoutes,
    TunRuleSelectors,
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
    active: Option<TunRuntime>,
}

impl TunSlot {
    /// Starts, restarts or stops the listener for `raw`. An unchanged configuration leaves the
    /// running listener alone; a failed start is logged and leaves TUN disabled.
    pub(super) async fn update(
        &mut self,
        raw: &RawConfig,
        live: watch::Receiver<Arc<Live>>,
        sessions: &UdpSessions,
    ) {
        let mut tun = raw.tun.sorted();
        let inet4 = tun_inet4_address(&raw.dns.fake_ip_range);
        if self
            .last
            .as_ref()
            .is_some_and(|(last, address)| *address == inet4 && same_listener(last, &tun))
        {
            return;
        }
        self.close().await;
        if tun.enable {
            match TunRuntime::start(
                &tun,
                std::slice::from_ref(&inet4),
                TunnelRoute::default(),
                live,
                sessions,
            )
            .await
            {
                Ok((active, address)) => {
                    log(
                        raw,
                        LogLevel::Info,
                        &format!("[TUN] Tun adapter listening at: {address}"),
                    );
                    self.active = Some(active);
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

    /// The interface of the running listener.
    pub(super) fn device(&self) -> Option<String> {
        self.active
            .as_ref()
            .map(|active| active.listener.name().to_owned())
    }

    pub(super) fn controller_config(&self) -> Option<RunningTunConfig> {
        let (config, inet4) = self.last.as_ref()?;
        let device = self.device()?;
        let mut raw = config.clone();
        raw.auto_redirect = uses_redirect(config);
        Some(RunningTunConfig {
            device: if config.file_descriptor == 0 {
                device
            } else {
                config.device.clone()
            },
            raw,
            inet4_address: inet4.clone(),
        })
    }

    /// Stops the listener and releases its network resources.
    pub(super) async fn close(&mut self) {
        if let Some(active) = self.active.take() {
            active.close().await;
        }
    }
}

#[derive(Default)]
pub(super) struct NamedTunListeners {
    active: HashMap<String, (NamedTunConfig, TunRuntime)>,
}

impl NamedTunListeners {
    pub(super) async fn update(
        &mut self,
        configs: Vec<NamedTunConfig>,
        live: watch::Receiver<Arc<Live>>,
        sessions: &UdpSessions,
    ) {
        let mut previous = std::mem::take(&mut self.active);
        for config in configs {
            let name = config.listener.name.clone();
            if let Some((old, active)) = previous.remove(&name) {
                if old == config {
                    self.active.insert(name, (old, active));
                    continue;
                }
                active.close().await;
            }
            let route = TunnelRoute {
                name: Some(name.clone()),
                proxy: config.listener.proxy.clone(),
                rule: config.listener.rule.clone(),
            };
            match TunRuntime::start(
                &config.tun,
                &config.inet4_address,
                route,
                live.clone(),
                sessions,
            )
            .await
            {
                Ok((active, address)) => {
                    log(
                        &live.borrow().running.raw,
                        LogLevel::Info,
                        &format!("Tun[{name}] proxy listening at: {address}"),
                    );
                    self.active.insert(name, (config, active));
                }
                Err(error) => log(
                    &live.borrow().running.raw,
                    LogLevel::Error,
                    &format!("Listener {name} listen err: {error}"),
                ),
            }
        }
        for (_, active) in previous.into_values() {
            active.close().await;
        }
    }

    pub(super) async fn close(&mut self) {
        for (_, (_, active)) in self.active.drain() {
            active.close().await;
        }
    }
}

struct TunRuntime {
    #[cfg(target_os = "macos")]
    dns: Option<apple_dns::AppleDns>,
    #[cfg(any(
        target_os = "linux",
        target_os = "android",
        target_os = "macos",
        target_os = "ios",
        windows
    ))]
    routing: Option<TunRouting>,
    #[cfg(any(target_os = "linux", target_os = "android"))]
    redirect: Option<redirect::Redirect>,
    #[cfg(any(
        target_os = "linux",
        target_os = "android",
        target_os = "macos",
        target_os = "ios",
        windows
    ))]
    interface_monitor: Option<InterfaceMonitor>,
    #[cfg(any(target_os = "linux", target_os = "android"))]
    _dial_mark: Option<TunDialMark>,
    listener: TunListener,
}

impl TunRuntime {
    async fn start(
        tun: &RawTun,
        inet4: &[String],
        route: TunnelRoute,
        live: watch::Receiver<Arc<Live>>,
        sessions: &UdpSessions,
    ) -> Result<(Self, String), String> {
        let mut tun = tun.clone();
        #[cfg(any(target_os = "linux", target_os = "android"))]
        let filters = RouteFilters::parse(&tun)?;
        #[cfg(all(target_os = "android", not(feature = "android-cmfa")))]
        let filters = filters.with_android_packages(&tun, &live).await?;
        #[cfg(any(target_os = "linux", target_os = "android"))]
        validate_mac_filters(&tun)?;
        if check_dns_mode(&tun.dns_mode).is_err() {
            log(
                &live.borrow().running.raw,
                LogLevel::Warning,
                &format!("[TUN] ignored invalid dns-mode: {}", tun.dns_mode),
            );
            tun.dns_mode.clear();
        }
        let tun = &tun;
        let mut options = listener_options(tun, inet4, route)?;
        #[cfg(any(target_os = "linux", target_os = "android"))]
        if let Some(error) = redirect_config_error(tun, &live.borrow().running.raw) {
            return Err(error);
        }
        #[cfg(any(target_os = "linux", target_os = "android"))]
        let marks = marked_redirect(tun)
            .then(|| {
                TunRedirectMarks::new(
                    tun.auto_redirect_input_mark,
                    tun.auto_redirect_output_mark,
                    tun.auto_redirect_iproute2_fallback_rule_index,
                )
            })
            .transpose()
            .map_err(|error| error.to_string())?;
        #[cfg(any(target_os = "linux", target_os = "android"))]
        let dial_mark = marks
            .map(|marks| {
                let configured = live.borrow().running.raw.effective_routing_mark();
                (configured == 0)
                    .then(|| TunDialMark::claim(marks.output))
                    .flatten()
                    .ok_or_else(|| {
                        "not allowed setting global routing-mark when working with autoRedirectMarkMode"
                            .to_owned()
                    })
            })
            .transpose()?;
        #[cfg(not(any(
            target_os = "linux",
            target_os = "android",
            target_os = "macos",
            target_os = "ios"
        )))]
        if tun.file_descriptor > 0 {
            log(
                &live.borrow().running.raw,
                LogLevel::Warning,
                &format!(
                    "[TUN] get tun name failed for fd {}, fallback to use tun interface name {}",
                    tun.file_descriptor, tun.device,
                ),
            );
        }
        if let Some(error) = platform_error(tun) {
            return Err(error.to_owned());
        }
        options.congestion = mipstack_congestion(tun)?;
        let active = live.clone();
        let current: CurrentTunnel = Arc::new(move || active.borrow().running.tunnel.clone());
        #[cfg(windows)]
        let (listener, routing, interface_monitor) =
            windows::start(tun, &options, current, &live, sessions).await?;
        #[cfg(not(windows))]
        let listener = open_listener(tun.file_descriptor, &options, current, sessions)?;
        if tun.file_descriptor > 0 {
            log(
                &live.borrow().running.raw,
                LogLevel::Debug,
                &format!(
                    "[TUN] use tun name {} for fd {}",
                    listener.name(),
                    tun.file_descriptor
                ),
            );
        }
        #[cfg(any(
            target_os = "linux",
            target_os = "android",
            target_os = "macos",
            target_os = "ios"
        ))]
        let (routing, interface_monitor) = {
            let monitor = match start_monitor(tun, listener.name(), &live).await {
                Ok(monitor) => monitor,
                Err(error) => {
                    listener.close().await;
                    return Err(error);
                }
            };
            let routing = if tun.file_descriptor == 0
                && (tun.auto_route || cfg!(any(target_os = "linux", target_os = "android")))
            {
                #[cfg(any(target_os = "macos", target_os = "ios"))]
                let setup = install_apple_routes(&listener, &options, tun);
                #[cfg(any(target_os = "linux", target_os = "android"))]
                let setup = TunRouting::start(
                    &listener,
                    &options,
                    tun,
                    &filters,
                    marks,
                    #[cfg(target_os = "android")]
                    monitor.as_ref(),
                );
                match setup {
                    Ok(routing) => Some(routing),
                    Err(error) => {
                        if let Some(monitor) = monitor {
                            monitor.close().await;
                        }
                        listener.close().await;
                        return Err(format!("configure tun interface: {error}"));
                    }
                }
            } else {
                None
            };
            (routing, monitor)
        };
        #[cfg(target_os = "macos")]
        let dns = match apple_dns::AppleDns::apply(
            listener.name(),
            tun.file_descriptor,
            &tun.dns_mode,
            &options.inet4_address,
            &options.inet6_address,
        ) {
            Ok(dns) => dns,
            Err(error) => {
                drop(routing);
                if let Some(monitor) = interface_monitor {
                    monitor.close().await;
                }
                listener.close().await;
                return Err(format!("configure tun interface: set DNS: {error}"));
            }
        };
        #[cfg(any(target_os = "linux", target_os = "android"))]
        let redirect = if tun.auto_redirect {
            match redirect::Redirect::start(tun, &listener, &options, &filters, marks, live.clone())
                .await
            {
                Ok(redirect) => Some(redirect),
                Err(error) => {
                    if let Some(routing) = routing {
                        routing.close().await;
                    }
                    if let Some(monitor) = interface_monitor {
                        monitor.close().await;
                    }
                    listener.close().await;
                    return Err(error);
                }
            }
        } else {
            None
        };
        if !tun.auto_detect_interface {
            live.borrow().running.tunnel.resolver().reset_connections();
        }
        let fd_label = if tun.file_descriptor == 0 {
            String::new()
        } else {
            format!("(fd={})", tun.file_descriptor)
        };
        let address = format!(
            "{}{fd_label}({},{}), mtu: {}, auto route: {}, auto redir: {}, ip stack: {}, dns mode: {}",
            listener.name(),
            go_list(&options.inet4_address),
            go_list(&options.inet6_address),
            options.mtu,
            tun.auto_route,
            uses_redirect(tun),
            tun.stack_name(),
            tun.dns_mode,
        );
        let active = Self {
            #[cfg(target_os = "macos")]
            dns,
            #[cfg(any(
                target_os = "linux",
                target_os = "android",
                target_os = "macos",
                target_os = "ios",
                windows
            ))]
            routing,
            #[cfg(any(
                target_os = "linux",
                target_os = "android",
                target_os = "macos",
                target_os = "ios",
                windows
            ))]
            interface_monitor,
            #[cfg(any(target_os = "linux", target_os = "android"))]
            _dial_mark: dial_mark,
            #[cfg(any(target_os = "linux", target_os = "android"))]
            redirect,
            listener,
        };
        Ok((active, address))
    }

    async fn close(self) {
        #[cfg(target_os = "macos")]
        drop(self.dns);
        #[cfg(any(target_os = "linux", target_os = "android"))]
        if let Some(redirect) = self.redirect {
            redirect.close().await;
        }
        #[cfg(any(target_os = "linux", target_os = "android"))]
        if let Some(routing) = self.routing {
            routing.close().await;
        }
        #[cfg(any(target_os = "macos", target_os = "ios"))]
        drop(self.routing);
        #[cfg(any(
            target_os = "linux",
            target_os = "android",
            target_os = "macos",
            target_os = "ios",
            windows
        ))]
        if let Some(monitor) = self.interface_monitor {
            monitor.close().await;
        }
        self.listener.close().await;
        // The Windows route guard holds the last adapter handle. Release
        // it before removing the filtering session and flushing cached DNS.
        #[cfg(windows)]
        drop(self.routing);
    }
}

#[cfg(any(target_os = "linux", target_os = "android"))]
fn validate_mac_filters(tun: &RawTun) -> Result<(), String> {
    for (field, addresses) in [
        ("include_mac_address", &tun.include_mac_address),
        ("exclude_mac_address", &tun.exclude_mac_address),
    ] {
        if let Some(address) = addresses
            .iter()
            .find(|address| mac_address_digits(address).is_none())
        {
            let name = if address.is_empty() {
                String::new()
            } else {
                format!("address {address}: ")
            };
            return Err(format!("parse {field}: {name}invalid MAC address"));
        }
    }
    Ok(())
}

#[cfg(any(target_os = "linux", target_os = "android"))]
fn mac_address_digits(address: &str) -> Option<usize> {
    let bytes = address.as_bytes();
    let (separator, width) = match (bytes.get(2), bytes.get(4)) {
        (Some(&separator @ (b':' | b'-')), _) => (separator, 2),
        (_, Some(b'.')) => (b'.', 4),
        _ if bytes.iter().all(u8::is_ascii_hexdigit) => {
            return Some(bytes.len()).filter(|len| matches!(len, 12 | 16 | 40));
        }
        _ => return None,
    };
    let digits = bytes
        .split(|&byte| byte == separator)
        .try_fold(0, |count, group| {
            (group.len() == width && group.iter().all(u8::is_ascii_hexdigit))
                .then_some(count + width)
        });
    digits.filter(|len| matches!(len, 12 | 16 | 40))
}

fn open_listener(
    #[cfg_attr(
        not(any(
            target_os = "linux",
            target_os = "android",
            target_os = "macos",
            target_os = "ios",
            windows
        )),
        allow(unused_variables)
    )]
    file_descriptor: i64,
    options: &TunOptions,
    tunnel: CurrentTunnel,
    sessions: &UdpSessions,
) -> Result<TunListener, String> {
    #[cfg(windows)]
    if file_descriptor != 0 {
        return Err("configure tun interface: invalid argument".to_owned());
    }
    #[cfg(any(
        target_os = "linux",
        target_os = "android",
        target_os = "macos",
        target_os = "ios"
    ))]
    if file_descriptor != 0 {
        let fd = duplicate_descriptor(file_descriptor)
            .map_err(|error| format!("configure tun interface: {error}"))?;
        return TunListener::start_from_fd_with_sessions(options, tunnel, fd, sessions.clone());
    }
    TunListener::start_with_sessions(options, tunnel, sessions.clone())
}

#[cfg(any(
    target_os = "linux",
    target_os = "android",
    target_os = "macos",
    target_os = "ios"
))]
#[expect(
    unsafe_code,
    reason = "duplication takes a raw descriptor number from the configuration"
)]
fn duplicate_descriptor(fd: i64) -> std::io::Result<OwnedFd> {
    let fd = RawFd::try_from(fd).map_err(|_| std::io::Error::from_raw_os_error(libc::EBADF))?;
    // SAFETY: fcntl checks the descriptor and the duplication command takes one integer.
    let duplicate = unsafe { libc::fcntl(fd, libc::F_DUPFD_CLOEXEC, 3) };
    if duplicate == -1 {
        return Err(std::io::Error::last_os_error());
    }
    // SAFETY: successful F_DUPFD_CLOEXEC returns a new descriptor that we own.
    Ok(unsafe { OwnedFd::from_raw_fd(duplicate) })
}

#[cfg(any(target_os = "macos", target_os = "ios"))]
fn install_apple_routes(
    listener: &TunListener,
    options: &TunOptions,
    tun: &RawTun,
) -> std::io::Result<TunRouting> {
    let (include, exclude) = tun_route_prefixes(tun)?;
    let routes = mahoro_net::interfaces::apple_routes(
        &options.inet4_address,
        &options.inet6_address,
        &include,
        &exclude,
    );
    listener.install_routes(routes)
}

#[cfg(any(
    target_os = "linux",
    target_os = "android",
    target_os = "macos",
    target_os = "ios",
    windows
))]
async fn start_monitor(
    tun: &RawTun,
    name: &str,
    live: &watch::Receiver<Arc<Live>>,
) -> Result<Option<InterfaceMonitor>, String> {
    if !tun.auto_route && !tun.auto_detect_interface {
        return Ok(None);
    }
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
        let stats = live.running.tunnel.stats();
        if let Some(book) = stats.logbook() {
            book.record(mahoro_core::cache::logbook::Kind::TunNetworkChanged);
        }
        if let Some(ledger) = stats.ledger()
            && live.running.raw.interface_name.is_empty()
        {
            ledger.set_interface(name.unwrap_or_default());
        }
        live.running.tunnel.resolver().reset_connections();
    };
    InterfaceMonitor::start(name.to_owned(), tun.auto_detect_interface, notify)
        .await
        .map(Some)
        .map_err(|error| {
            if error.kind() == std::io::ErrorKind::AlreadyExists {
                error.to_string()
            } else {
                format!("start NetworkUpdateMonitor: {error}")
            }
        })
}

#[cfg(any(target_os = "linux", target_os = "android"))]
struct TunRouting {
    #[cfg(target_os = "linux")]
    dns: Option<ResolvedDns>,
    #[cfg(target_os = "android")]
    watcher: tokio::task::JoinSet<()>,
    routes: Option<TunRoutes>,
}

#[cfg(any(target_os = "linux", target_os = "android"))]
impl TunRouting {
    fn start(
        listener: &TunListener,
        options: &TunOptions,
        tun: &RawTun,
        filters: &RouteFilters,
        marks: Option<TunRedirectMarks>,
        #[cfg(target_os = "android")] monitor: Option<&InterfaceMonitor>,
    ) -> std::io::Result<Self> {
        #[cfg(target_os = "android")]
        let mut vpn = monitor.map(InterfaceMonitor::android_vpn);
        let routes = if tun.auto_route || !options.inet6_address.is_empty() {
            Some(Self::install_routes(
                listener,
                options,
                tun,
                filters,
                marks,
                #[cfg(target_os = "android")]
                vpn.as_mut().and_then(|receiver| {
                    (*receiver.borrow_and_update())
                        .then(mahoro_net::interfaces::auto_detect::override_android_vpn)
                }),
            )?)
        } else {
            None
        };
        #[cfg(target_os = "linux")]
        let dns = ResolvedDns::apply(
            listener.name(),
            &tun.dns_mode,
            tun.auto_route,
            &options.inet4_address,
            &options.inet6_address,
        )
        .map_err(|error| std::io::Error::other(format!("set search domain: {error}")))?;
        #[cfg(target_os = "android")]
        let (routes, watcher) = {
            let mut routes = routes;
            let mut watcher = tokio::task::JoinSet::new();
            if tun.auto_route
                && let Some(mut vpn) = vpn
                && let Some(mut policy) = routes.take()
            {
                watcher.spawn(async move {
                    while vpn.changed().await.is_ok() {
                        if let Err(error) = policy.update_android_vpn(*vpn.borrow_and_update()) {
                            crate::log_line("error", &format!("[TUN] reset route: {error}"));
                        }
                    }
                });
            }
            (routes, watcher)
        };
        Ok(Self {
            #[cfg(target_os = "linux")]
            dns,
            #[cfg(target_os = "android")]
            watcher,
            routes,
        })
    }

    fn install_routes(
        listener: &TunListener,
        options: &TunOptions,
        tun: &RawTun,
        filters: &RouteFilters,
        marks: Option<TunRedirectMarks>,
        #[cfg(target_os = "android")] android_vpn: Option<bool>,
    ) -> std::io::Result<TunRoutes> {
        let mode = if tun.auto_route {
            let indices = TunRouteIndices::new(tun.iproute2_table_index, tun.iproute2_rule_index)?;
            match marks {
                Some(marks) => TunRouteMode::Redirect { indices, marks },
                None => TunRouteMode::Automatic {
                    indices,
                    strict: tun.strict_route,
                },
            }
        } else {
            TunRouteMode::ManualIpv6 {
                table: TunRouteTable::new(tun.iproute2_table_index)?,
            }
        };
        let (include, exclude) = tun_route_prefixes(tun)?;
        TunRoutes::install(
            listener.index(),
            listener.name(),
            &options.inet4_address,
            &options.inet6_address,
            TunRouteOptions {
                mode,
                include: &include,
                exclude: &exclude,
                selectors: TunRuleSelectors {
                    #[cfg(target_os = "android")]
                    android_vpn,
                    include_interfaces: &tun.include_interface,
                    exclude_interfaces: &tun.exclude_interface,
                    include_uids: &filters.include_uids,
                    exclude_uids: &filters.exclude_uids,
                    exclude_source_ports: &filters.exclude_source_ports,
                    exclude_destination_ports: &filters.exclude_destination_ports,
                },
            },
        )
    }

    async fn close(self) {
        #[cfg(target_os = "android")]
        {
            let mut watcher = self.watcher;
            watcher.shutdown().await;
        }
        #[cfg(target_os = "linux")]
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

/// The pinned reload comparison omits loopback addresses and port exclusions. The running
/// listener keeps those settings until a compared setting changes.
fn same_listener(last: &RawTun, requested: &RawTun) -> bool {
    if last == requested {
        return true;
    }
    let compared = |tun: &RawTun| RawTun {
        loopback_address: Vec::new(),
        exclude_src_port: Vec::new(),
        exclude_src_port_range: Vec::new(),
        exclude_dst_port: Vec::new(),
        exclude_dst_port_range: Vec::new(),
        ..tun.clone()
    };
    compared(last) == compared(requested)
}

#[cfg(any(target_os = "linux", target_os = "android"))]
struct RouteFilters {
    include_uids: Vec<RangeInclusive<u32>>,
    exclude_uids: Vec<RangeInclusive<u32>>,
    exclude_source_ports: Vec<RangeInclusive<u16>>,
    exclude_destination_ports: Vec<RangeInclusive<u16>>,
}

#[cfg(any(target_os = "linux", target_os = "android"))]
impl RouteFilters {
    #[cfg(all(target_os = "android", not(feature = "android-cmfa")))]
    async fn with_android_packages(
        mut self,
        tun: &RawTun,
        live: &watch::Receiver<Arc<Live>>,
    ) -> Result<Self, String> {
        use mahoro_net::interfaces::auto_route::android::AndroidSelectors;

        let users = tun.include_android_user.clone();
        let include = tun.include_package.clone();
        let exclude = tun.exclude_package.clone();
        let selectors =
            tokio::task::spawn_blocking(move || AndroidSelectors::load(&users, &include, &exclude))
                .await
                .map_err(|error| error.to_string())?
                .map_err(|error| format!("build android rules: read packages list: {error}"))?;
        for message in selectors.diagnostics {
            log(&live.borrow().running.raw, LogLevel::Warning, &message);
        }
        self.include_uids.extend(selectors.include);
        self.exclude_uids.extend(selectors.exclude);
        Ok(self)
    }

    fn parse(tun: &RawTun) -> Result<Self, String> {
        Ok(Self {
            include_uids: number_ranges(&tun.include_uid, &tun.include_uid_range, |uid| uid)
                .map_err(|error| format!("parse include_uid_range: {error}"))?,
            exclude_uids: number_ranges(&tun.exclude_uid, &tun.exclude_uid_range, |uid| uid)
                .map_err(|error| format!("parse exclude_uid_range: {error}"))?,
            exclude_source_ports: number_ranges(
                &tun.exclude_src_port,
                &tun.exclude_src_port_range,
                |port| port as u16,
            )
            .map_err(|error| format!("parse exclude_src_port_range: {error}"))?,
            exclude_destination_ports: number_ranges(
                &tun.exclude_dst_port,
                &tun.exclude_dst_port_range,
                |port| port as u16,
            )
            .map_err(|error| format!("parse exclude_dst_port_range: {error}"))?,
        })
    }
}

#[cfg(any(target_os = "linux", target_os = "android"))]
fn number_ranges<T: Copy>(
    values: &[T],
    ranges: &[String],
    narrow: impl Fn(u32) -> T,
) -> Result<Vec<RangeInclusive<T>>, String> {
    let mut result: Vec<_> = values.iter().map(|&value| value..=value).collect();
    let parse_bound = |value: &str, bound| {
        parse_go_uint32(value).map(&narrow).map_err(|error| {
            format!(
                "parse range {bound}: strconv.ParseUint: parsing {}: {error}",
                quote_diagnostic(value),
            )
        })
    };
    for range in ranges {
        let (start, end) = range
            .split_once(':')
            .ok_or_else(|| format!("missing ':' in range: {range}"))?;
        if start.is_empty() {
            return Err(format!("missing range start: {range}"));
        }
        if end.is_empty() {
            return Err(format!("missing range end: {range}"));
        }
        result.push(parse_bound(start, "start")?..=parse_bound(end, "end")?);
    }
    Ok(result)
}

#[cfg(any(
    target_os = "linux",
    target_os = "android",
    target_os = "macos",
    target_os = "ios",
    windows
))]
fn tun_route_prefixes(tun: &RawTun) -> std::io::Result<(Vec<IpNet>, Vec<IpNet>)> {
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
    Ok((include, exclude))
}

#[cfg(any(
    target_os = "linux",
    target_os = "android",
    target_os = "macos",
    target_os = "ios",
    windows
))]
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

fn listener_options(
    tun: &RawTun,
    inet4: &[String],
    route: TunnelRoute,
) -> Result<TunOptions, String> {
    let dns_hijack = parse_dns_hijack(&tun.dns_hijack)?;
    let parse_addresses = |prefixes: &[String]| {
        prefixes
            .iter()
            .map(|prefix| {
                prefix
                    .parse::<IpNet>()
                    .map_err(|_| format!("netip.ParsePrefix({prefix:?}): invalid prefix"))
            })
            .collect::<Result<Vec<_>, _>>()
    };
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
    let mut loopback_addresses = Vec::with_capacity(tun.loopback_address.len());
    for address in tun
        .loopback_address
        .iter()
        .filter(|address| !address.is_empty())
    {
        if let Some((ip, zone)) = address.split_once('%')
            && !zone.is_empty()
            && ip.parse::<Ipv6Addr>().is_ok()
        {
            // Packets carry address bytes and no zone, so zoned selectors cannot match them.
            continue;
        }
        loopback_addresses.push(
            address
                .parse::<IpAddr>()
                .map_err(|_| format!("netip.ParseAddr({address:?}): invalid loopback address"))?,
        );
    }
    Ok(TunOptions {
        device,
        mtu,
        gso: tun.gso,
        inet4_address: parse_addresses(inet4)?,
        inet6_address: parse_addresses(&tun.inet6_address)?,
        loopback_addresses,
        dns_hijack,
        disable_icmp_forwarding: tun.disable_icmp_forwarding,
        icmp_timeout,
        congestion: None,
        route,
    })
}

fn mipstack_congestion(tun: &RawTun) -> Result<Option<Congestion>, String> {
    if tun.stack_name() != "Mips" || tun.congestion_controller.is_empty() {
        return Ok(None);
    }
    let name: String = tun
        .congestion_controller
        .chars()
        .map(|ch| ch.to_lowercase().next().unwrap_or(ch))
        .collect();
    match name.as_str() {
        "reno" => Ok(Some(Congestion::Reno)),
        "cubic" => Ok(Some(Congestion::Cubic)),
        "bbr" => Ok(Some(Congestion::BbrV1)),
        "bbr3" => Ok(Some(Congestion::Bbr)),
        _ => Err(format!("invalid TCP congestion control: {name}")),
    }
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
#[cfg(any(target_os = "linux", target_os = "android"))]
pub(crate) fn validate_route_indices(tun: &RawTun) -> Result<(), String> {
    if !tun.enable || tun.file_descriptor != 0 {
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

/// The reference has no network monitor or device backend outside Linux,
/// Android, Windows and Apple platforms. It reports the failing startup step
/// and keeps the daemon available for a controller retry.
fn platform_error(tun: &RawTun) -> Option<&'static str> {
    if cfg!(any(
        target_os = "linux",
        target_os = "android",
        target_os = "macos",
        target_os = "ios",
        windows
    )) {
        return None;
    }
    if tun.auto_route || tun.auto_detect_interface {
        Some("create NetworkUpdateMonitor: invalid argument")
    } else {
        Some("configure tun interface: invalid argument")
    }
}

fn uses_redirect(tun: &RawTun) -> bool {
    cfg!(any(target_os = "linux", target_os = "android")) && tun.auto_redirect
}

/// Checks the TUN options this build serves. Unsupported options go to the reference backend.
pub(crate) fn ensure_supported(tun: &RawTun, raw: &RawConfig) -> Result<(), String> {
    if !tun.enable {
        return Ok(());
    }
    if platform_error(tun).is_some() {
        return Ok(());
    }
    let apple = cfg!(target_os = "macos")
        || (cfg!(target_os = "ios")
            && (tun.file_descriptor != 0
                || check_dns_mode(&tun.dns_mode).is_err()
                || matches!(tun.dns_mode.as_str(), "" | "disabled")));
    if !cfg!(any(target_os = "linux", target_os = "android", windows)) && !apple {
        return Err("TUN is unavailable on this platform".to_owned());
    }
    #[cfg(any(target_os = "linux", target_os = "android"))]
    validate_route_indices(tun)?;
    if uses_redirect(tun) && redirect_config_error(tun, raw).is_none() && !supports_redirect() {
        return Err("TUN auto-redirect is unavailable".to_owned());
    }
    Ok(())
}

fn redirect_config_error(tun: &RawTun, raw: &RawConfig) -> Option<String> {
    if !tun.auto_redirect {
        return None;
    }
    if !tun.auto_route {
        return Some("`auto-route` is required by `auto-redirect`".to_owned());
    }
    for (names, field) in [
        (&tun.route_address_set, "route-address-set"),
        (&tun.route_exclude_address_set, "route-exclude_address-set"),
    ] {
        if let Some(name) = names
            .iter()
            .find(|name| !raw.rule_providers.contains_key(*name))
        {
            return Some(format!("parse {field}: rule-set not found: {name}"));
        }
    }
    None
}

fn supports_redirect() -> bool {
    #[cfg(target_os = "linux")]
    return redirect::use_iptables() || nft::supports();
    #[cfg(not(target_os = "linux"))]
    cfg!(target_os = "android")
}

#[cfg(any(target_os = "linux", target_os = "android"))]
fn marked_redirect(tun: &RawTun) -> bool {
    tun.auto_redirect
        && (!tun.route_address_set.is_empty() || !tun.route_exclude_address_set.is_empty())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mipstack_keeps_distinct_bbr_versions_and_other_stacks_ignore_the_option() {
        let mut tun = RawTun {
            congestion_controller: "BBR".to_owned(),
            ..RawTun::default()
        };
        assert_eq!(mipstack_congestion(&tun), Ok(Some(Congestion::BbrV1)));
        tun.congestion_controller = "BbR3".to_owned();
        assert_eq!(mipstack_congestion(&tun), Ok(Some(Congestion::Bbr)));
        tun.congestion_controller = "İ".to_owned();
        assert_eq!(
            mipstack_congestion(&tun),
            Err("invalid TCP congestion control: i".to_owned())
        );
        for stack in ["system", "mixed", "gvisor"] {
            tun.stack = stack.to_owned();
            assert_eq!(mipstack_congestion(&tun), Ok(None));
        }
    }

    #[test]
    fn default_route_policy_and_manual_tun_are_served() {
        let raw = RawConfig::default();
        let tun = RawTun {
            enable: true,
            ..RawTun::default()
        };
        if cfg!(target_os = "linux") {
            assert_eq!(ensure_supported(&tun, &raw), Ok(()));
            let strict = RawTun {
                strict_route: true,
                ..tun.clone()
            };
            assert_eq!(ensure_supported(&strict, &raw), Ok(()));
            let exclude_interface = RawTun {
                exclude_interface: vec!["spare0".to_owned()],
                ..strict
            };
            assert_eq!(ensure_supported(&exclude_interface, &raw), Ok(()));
            let plain = RawTun {
                auto_route: false,
                auto_detect_interface: false,
                ..tun.clone()
            };
            assert_eq!(ensure_supported(&plain, &raw), Ok(()));
            let detect = RawTun {
                auto_detect_interface: true,
                ..plain
            };
            assert_eq!(ensure_supported(&detect, &raw), Ok(()));
        }
        assert_eq!(ensure_supported(&RawTun::default(), &raw), Ok(()));
    }

    #[test]
    fn auto_redirect_requires_automatic_routing() {
        let raw = RawConfig::default();
        let tun = RawTun {
            auto_route: false,
            auto_redirect: true,
            ..RawTun::default()
        };
        assert_eq!(
            redirect_config_error(&tun, &raw).as_deref(),
            Some("`auto-route` is required by `auto-redirect`")
        );
    }

    #[test]
    fn addresses_print_as_go_slices() {
        let prefixes: Vec<IpNet> = vec!["198.18.0.1/30".parse().unwrap()];
        assert_eq!(go_list(&prefixes), "[198.18.0.1/30]");
        assert_eq!(go_list(&[]), "[]");
    }
}
