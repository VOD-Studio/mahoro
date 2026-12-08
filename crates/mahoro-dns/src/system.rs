//! Platform DNS server discovery for the `system` upstream.

use std::collections::HashSet;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant};

use tokio::sync::Mutex;

const REFRESH_INTERVAL: Duration = Duration::from_secs(5 * 60);
const DNS_PORT: u16 = 53;

#[derive(Debug, Default)]
pub(crate) struct SystemDns {
    state: Mutex<Servers>,
    defaults: Arc<[SocketAddr]>,
}

#[derive(Debug, Default)]
struct Servers {
    addresses: Arc<[SocketAddr]>,
    refreshed_at: Option<Instant>,
}

impl SystemDns {
    pub(crate) fn with_defaults() -> Self {
        Self {
            defaults: Arc::from([
                SocketAddr::from(([114, 114, 114, 114], DNS_PORT)),
                SocketAddr::from(([8, 8, 8, 8], DNS_PORT)),
            ]),
            ..Self::default()
        }
    }

    pub(crate) async fn servers(&self) -> io::Result<Arc<[SocketAddr]>> {
        let mut state = self.state.lock().await;
        if state
            .refreshed_at
            .is_some_and(|time| time.elapsed() < REFRESH_INTERVAL)
        {
            return Ok(state.addresses.clone());
        }

        match tokio::task::spawn_blocking(read_system_dns)
            .await
            .map_err(io::Error::other)?
        {
            Ok(mut addresses) => {
                let mut seen = HashSet::new();
                addresses.retain(|addr| seen.insert(*addr));
                state.refreshed_at = (!addresses.is_empty()).then(Instant::now);
                state.addresses = addresses.into();
            }
            Err(error) if state.addresses.is_empty() && self.defaults.is_empty() => {
                return Err(error);
            }
            Err(_) => {}
        }
        if state.addresses.is_empty() {
            Ok(self.defaults.clone())
        } else {
            Ok(state.addresses.clone())
        }
    }
}

#[cfg(not(windows))]
fn read_system_dns() -> io::Result<Vec<SocketAddr>> {
    use std::net::{Ipv6Addr, ToSocketAddrs};

    let config = std::fs::read("/etc/resolv.conf")?;
    let nameservers = String::from_utf8_lossy(&config)
        .lines()
        .filter_map(|line| {
            let mut words = line.split_whitespace();
            if words.next()? != "nameserver" {
                return None;
            }
            let address = words.next()?;
            if let Ok(ip) = address.parse::<IpAddr>() {
                return Some(SocketAddr::new(ip, DNS_PORT));
            }
            let (ip, zone) = address.split_once('%')?;
            ip.parse::<Ipv6Addr>().ok()?;
            if zone.is_empty() {
                return None;
            }
            (address, DNS_PORT).to_socket_addrs().ok()?.next()
        })
        .collect();
    Ok(nameservers)
}

#[cfg(windows)]
fn read_system_dns() -> io::Result<Vec<SocketAddr>> {
    use std::net::SocketAddrV6;

    let mut servers = Vec::new();
    let adapters = ipconfig::get_adapters().map_err(io::Error::other)?;
    for adapter in adapters {
        if adapter.oper_status() != ipconfig::OperStatus::IfOperStatusUp
            || adapter.gateways().is_empty()
        {
            continue;
        }
        for &ip in adapter.dns_servers() {
            match ip {
                IpAddr::V6(addr) if addr.octets().starts_with(&[0xfe, 0xc0]) => continue,
                IpAddr::V6(addr) if addr.is_unicast_link_local() => servers
                    .push(SocketAddrV6::new(addr, DNS_PORT, 0, adapter.ipv6_if_index()).into()),
                _ => servers.push(SocketAddr::new(ip, DNS_PORT)),
            }
        }
    }
    Ok(servers)
}
