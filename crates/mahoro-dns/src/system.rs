//! Platform DNS server discovery for the `system` upstream.

use std::collections::hash_map::Entry;
use std::collections::{HashMap, HashSet};
use std::io;
#[cfg(not(all(target_os = "android", feature = "android-cmfa")))]
use std::net::IpAddr;
use std::net::SocketAddr;
use std::sync::{Arc, LazyLock, RwLock};
use std::time::{Duration, Instant};

use tokio::sync::Mutex;

pub(crate) const REFRESH_INTERVAL: Duration = Duration::from_secs(5 * 60);
const DNS_PORT: u16 = 53;
const SYSTEM_DNS_DELETE_TIMES: u8 = 12;

static BLACKLIST: LazyLock<RwLock<HashMap<SocketAddr, usize>>> = LazyLock::new(RwLock::default);

#[cfg(all(target_os = "android", feature = "android-cmfa"))]
static ANDROID_SERVERS: RwLock<Vec<SocketAddr>> = RwLock::new(Vec::new());

/// Replace the nameservers supplied by the Android VPN host. The pinned CMFA
/// interface keeps existing DNS cache entries until a separate flush request.
#[cfg(all(target_os = "android", feature = "android-cmfa"))]
pub fn update_system_dns(servers: Vec<SocketAddr>) {
    *ANDROID_SERVERS
        .write()
        .unwrap_or_else(std::sync::PoisonError::into_inner) = servers;
}

/// Excludes an active TUN interface's DNS addresses from new system DNS discovery.
///
/// Dropping the registration restores discovery once the last owner releases it.
pub struct SystemDnsBlacklist(Box<[SocketAddr]>);

impl SystemDnsBlacklist {
    pub fn register(addresses: &[SocketAddr]) -> Self {
        let mut blacklist = BLACKLIST
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        for &address in addresses {
            *blacklist.entry(address).or_default() += 1;
        }
        Self(addresses.into())
    }
}

impl Drop for SystemDnsBlacklist {
    fn drop(&mut self) {
        let mut blacklist = BLACKLIST
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        for &address in &self.0 {
            if let Entry::Occupied(mut entry) = blacklist.entry(address) {
                if *entry.get() == 1 {
                    entry.remove();
                } else {
                    *entry.get_mut() -= 1;
                }
            }
        }
    }
}

#[derive(Debug, Default)]
pub(crate) struct SystemDns {
    state: Mutex<Servers>,
    defaults: Arc<[SocketAddr]>,
}

#[derive(Debug, Default)]
struct Servers {
    addresses: Arc<[SocketAddr]>,
    refreshed_at: Option<Instant>,
    known: HashMap<SocketAddr, u8>,
}

impl Servers {
    fn refresh(&mut self, addresses: Vec<SocketAddr>, blacklist: &HashMap<SocketAddr, usize>) {
        let mut seen = HashSet::new();
        let mut available = Vec::new();
        for address in addresses {
            if !seen.insert(address) {
                continue;
            }
            // Mihomo applies the blacklist when it creates a system DNS client.
            // A known client can be re-enabled while its address is blacklisted.
            if !blacklist.contains_key(&address) || self.known.contains_key(&address) {
                self.known.insert(address, 0);
                available.push(address);
            }
        }
        self.known.retain(|address, missed| {
            if seen.contains(address) {
                return true;
            }
            if *missed > SYSTEM_DNS_DELETE_TIMES {
                return false;
            }
            *missed += 1;
            true
        });
        self.refreshed_at = (!available.is_empty()).then(Instant::now);
        self.addresses = available.into();
    }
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
        #[cfg(feature = "embed")]
        {
            if let Some(provider) = crate::system_dns_provider() {
                let addresses = provider.servers().await?;
                // 宿主可能先读 DNS 再挂 TUN，不能等到下一次物理网络刷新才排除虚拟地址。
                let blacklist = BLACKLIST
                    .read()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                if blacklist.is_empty() || !addresses.iter().any(|a| blacklist.contains_key(a)) {
                    return Ok(addresses);
                }
                let usable: Arc<[_]> = addresses
                    .iter()
                    .copied()
                    .filter(|a| !blacklist.contains_key(a))
                    .collect();
                if usable.is_empty() {
                    return Err(io::ErrorKind::NotFound.into());
                }
                return Ok(usable);
            }
            if cfg!(target_env = "ohos") {
                return Err(io::Error::new(
                    io::ErrorKind::NotConnected,
                    "system DNS provider is not installed",
                ));
            }
        }
        // CMFA receives network changes directly from the embedding host.
        // It bypasses the discovery timer and interface blacklist.
        if cfg!(all(target_os = "android", feature = "android-cmfa")) {
            let addresses = read_system_dns()?;
            return Ok(if addresses.is_empty() {
                self.defaults.clone()
            } else {
                addresses.into()
            });
        }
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
            Ok(addresses) => {
                let blacklist = BLACKLIST
                    .read()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                state.refresh(addresses, &blacklist);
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

#[cfg(all(target_os = "android", feature = "android-cmfa"))]
fn read_system_dns() -> io::Result<Vec<SocketAddr>> {
    Ok(ANDROID_SERVERS
        .read()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .clone())
}

#[cfg(not(any(windows, all(target_os = "android", feature = "android-cmfa"))))]
fn read_system_dns() -> io::Result<Vec<SocketAddr>> {
    let config = std::fs::read("/etc/resolv.conf")?;
    Ok(parse_resolv_conf(&config))
}

#[cfg(not(any(windows, all(target_os = "android", feature = "android-cmfa"))))]
fn parse_resolv_conf(config: &[u8]) -> Vec<SocketAddr> {
    use std::net::{Ipv6Addr, ToSocketAddrs};

    String::from_utf8_lossy(config)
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
        .collect()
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

#[cfg(test)]
mod tests {
    use std::net::SocketAddrV6;

    use super::*;

    #[test]
    fn registration_preserves_other_owners_and_scoped_addresses() {
        let addr: SocketAddr = "[fd34:2674:7fc0::2]:53".parse().unwrap();
        let SocketAddr::V6(v6) = addr else {
            unreachable!();
        };
        let scoped = SocketAddr::from(SocketAddrV6::new(*v6.ip(), v6.port(), 0, 7));
        let first = SystemDnsBlacklist::register(&[addr]);
        let second = SystemDnsBlacklist::register(&[addr]);
        drop(first);

        let mut state = Servers::default();
        {
            let blacklist = BLACKLIST.read().unwrap();
            state.refresh(vec![addr, scoped, scoped], &blacklist);
            assert_eq!(&*state.addresses, &[scoped]);
        }
        drop(second);
        let blacklist = BLACKLIST.read().unwrap();
        state.refresh(vec![addr, scoped], &blacklist);
        assert_eq!(&*state.addresses, &[addr, scoped]);
    }

    #[test]
    fn a_blacklisted_system_server_remains_known_until_it_ages_out() {
        let peer: SocketAddr = "198.18.0.2:53".parse().unwrap();
        let other: SocketAddr = "127.0.0.3:53".parse().unwrap();
        let blacklist = HashMap::from([(peer, 1)]);
        let mut fresh = Servers::default();
        fresh.refresh(vec![peer], &blacklist);
        assert!(fresh.addresses.is_empty());
        assert!(fresh.refreshed_at.is_none());

        let mut known = Servers::default();
        known.refresh(vec![peer], &HashMap::new());
        known.refresh(vec![peer], &blacklist);
        assert_eq!(&*known.addresses, &[peer]);
        known.refresh(vec![other], &blacklist);
        assert_eq!(&*known.addresses, &[other]);
        known.refresh(vec![peer, other], &blacklist);
        assert_eq!(&*known.addresses, &[peer, other]);
        for _ in 0..=SYSTEM_DNS_DELETE_TIMES {
            known.refresh(vec![other], &blacklist);
        }
        assert!(known.known.contains_key(&peer));
        known.refresh(vec![other], &blacklist);
        assert!(!known.known.contains_key(&peer));
        known.refresh(vec![peer, other], &blacklist);
        assert_eq!(&*known.addresses, &[other]);
    }

    #[cfg(not(any(windows, all(target_os = "android", feature = "android-cmfa"))))]
    #[test]
    fn parse_resolv_conf_handles_comments_ipv4_ipv6_and_invalid_entries() {
        let sample = b"\
# comment line
; semicolon comment
search corp.example
\tnameserver   1.1.1.1   # inline trailing token
nameserver 2606:4700:4700::1111
nameserver not-an-ip
nameserver fe80::1%
nameserver
nameserver 8.8.8.8
";
        let parsed = parse_resolv_conf(sample);
        assert_eq!(
            parsed,
            vec![
                "1.1.1.1:53".parse().unwrap(),
                "[2606:4700:4700::1111]:53".parse().unwrap(),
                "8.8.8.8:53".parse().unwrap(),
            ]
        );
    }
}
