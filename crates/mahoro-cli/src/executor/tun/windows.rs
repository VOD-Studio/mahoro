//! Windows starts its network monitor before Wintun and keeps it across
//! slow adapter startup retries. Immediate failures are reported once.

use std::time::{Duration, Instant};

use super::{
    Arc, CurrentTunnel, InterfaceMonitor, Live, LogLevel, RawTun, TunListener, TunOptions,
    TunRouting, log, open_listener, start_monitor, watch,
};

const ATTEMPTS: u8 = 3;

pub(super) async fn start(
    tun: &RawTun,
    options: &TunOptions,
    current: CurrentTunnel,
    live: &watch::Receiver<Arc<Live>>,
) -> Result<(TunListener, Option<TunRouting>, Option<InterfaceMonitor>), String> {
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
    let monitor = start_monitor(tun, &options.device, live).await?;
    let mut attempt = 0;
    let error = loop {
        attempt += 1;
        let started = Instant::now();
        let error = match open_listener(tun.file_descriptor, options, current.clone()) {
            Ok(listener) => match install_windows_network(&listener, options, tun) {
                Ok(routing) => return Ok((listener, Some(routing), monitor)),
                Err(error) => {
                    listener.close().await;
                    format!("configure tun interface: {error}")
                }
            },
            Err(error) => error,
        };
        let Some(message) = retry_message(&error, started.elapsed(), attempt) else {
            break error;
        };
        log(&live.borrow().running.raw, LogLevel::Warning, &message);
        if attempt == ATTEMPTS {
            break error;
        }
    };
    if let Some(monitor) = monitor {
        monitor.close().await;
    }
    Err(error)
}

fn retry_message(error: &str, elapsed: Duration, attempt: u8) -> Option<String> {
    if elapsed < Duration::from_secs(1) {
        return None;
    }
    let detail = error.strip_prefix("configure tun interface: ")?;
    Some(format!(
        "Start Tun interface timeout: {detail} [retrying {attempt}/{ATTEMPTS}]"
    ))
}

fn install_windows_network(
    listener: &TunListener,
    options: &TunOptions,
    tun: &RawTun,
) -> std::io::Result<TunRouting> {
    use mahoro_inbound::tun::WindowsNetwork;
    use mahoro_net::interfaces::{tun_dns_servers, windows_routes};

    let inet4 = &options.inet4_address;
    let inet6 = &options.inet6_address;
    let dns = match tun.dns_mode.as_str() {
        "disabled" => Vec::new(),
        "" if !tun.auto_route => Vec::new(),
        _ => tun_dns_servers(inet4, inet6)?,
    };
    let routes = if tun.auto_route {
        let (include, exclude) = super::tun_route_prefixes(tun)?;
        windows_routes(inet4, inet6, &include, &exclude)
    } else {
        Vec::new()
    };
    listener.install_windows_network(WindowsNetwork {
        mtu: options.mtu,
        ipv4: !inet4.is_empty(),
        ipv6: !inet6.is_empty(),
        auto_route: tun.auto_route,
        strict_route: tun.strict_route,
        hijack_dns: matches!(tun.dns_mode.as_str(), "" | "hijack"),
        dns,
        routes,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn windows_retries_only_slow_adapter_errors_and_keeps_the_reference_diagnostic() {
        let error = "configure tun interface: already exists";
        assert!(retry_message(error, Duration::from_millis(999), 1).is_none());
        assert!(retry_message("start tun stack: failed", Duration::from_secs(2), 1).is_none());
        for attempt in 1..=3 {
            assert_eq!(
                retry_message(error, Duration::from_secs(1), attempt).unwrap(),
                format!("Start Tun interface timeout: already exists [retrying {attempt}/3]")
            );
        }
    }
}
