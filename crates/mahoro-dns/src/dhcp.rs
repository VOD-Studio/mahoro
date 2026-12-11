//! Discover DNS servers from DHCPv4 offers without acquiring a lease.

use std::collections::HashMap;
use std::io;
use std::net::{Ipv4Addr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use network_interface::{Addr, NetworkInterface, NetworkInterfaceConfig, V4IfAddr};
use socket2::{Domain, Protocol, Socket, Type};
use tokio::net::UdpSocket;
use tokio::sync::{Mutex as AsyncMutex, watch};
use tokio::time::{Instant, timeout};

use crate::resolver::DnsError;

const INTERFACE_TTL: Duration = Duration::from_secs(20);
const DNS_SERVERS_TTL: Duration = Duration::from_secs(60 * 60);
const DISCOVERY_TIMEOUT: Duration = Duration::from_secs(60);
const DHCP_COOKIE: [u8; 4] = [99, 130, 83, 99];
const DHCP_OPTIONS: usize = 240;

type Servers = Arc<[SocketAddr]>;
type DiscoveryResult = Result<Servers, Arc<DnsError>>;

#[derive(Debug, Default)]
pub(crate) struct DhcpPool(Mutex<HashMap<String, Arc<DhcpClient>>>);

impl DhcpPool {
    pub(crate) async fn servers(&self, name: &str) -> Result<Servers, DnsError> {
        let client = self
            .0
            .lock()
            .expect("DHCP registry mutex poisoned")
            .entry(name.to_owned())
            .or_default()
            .clone();
        client.servers(name).await
    }
}

#[derive(Debug, Default)]
struct DhcpClient(AsyncMutex<DhcpState>);

#[derive(Debug, Default)]
struct DhcpState {
    checked_at: Option<Instant>,
    discovered_at: Option<Instant>,
    address: Option<V4IfAddr>,
    result: Option<DiscoveryResult>,
    pending: Option<watch::Receiver<Option<DiscoveryResult>>>,
}

impl DhcpClient {
    async fn servers(self: &Arc<Self>, name: &str) -> Result<Servers, DnsError> {
        let mut state = self.0.lock().await;
        if state
            .checked_at
            .is_none_or(|checked| checked.elapsed() >= INTERFACE_TTL)
        {
            let name = name.to_owned();
            let interface = tokio::task::spawn_blocking(move || find_interface(&name))
                .await
                .map_err(io::Error::other)?;
            state.checked_at = Some(Instant::now());
            match interface {
                Err(error) => {
                    state.address = None;
                    state.result = Some(Err(Arc::new(error)));
                    state.pending = None;
                }
                Ok(interface)
                    if state.pending.is_none()
                        && (state.address != Some(interface.address)
                            || state
                                .discovered_at
                                .is_none_or(|start| start.elapsed() >= DNS_SERVERS_TTL)) =>
                {
                    state.address = Some(interface.address);
                    state.discovered_at = Some(Instant::now());
                    let (publish, pending) = watch::channel(None);
                    state.pending = Some(pending.clone());
                    let client = self.clone();
                    tokio::spawn(async move {
                        let result = discover(interface).await.map_err(Arc::new);
                        let mut state = client.0.lock().await;
                        if state
                            .pending
                            .as_ref()
                            .is_some_and(|active| active.same_channel(&pending))
                        {
                            state.result = Some(result.clone());
                            state.pending = None;
                        }
                        publish.send_replace(Some(result));
                    });
                }
                Ok(_) => {}
            }
        }

        // Return stale results during a refresh. Only initial callers wait for an offer.
        if let Some(result) = &state.result {
            return result.clone().map_err(DnsError::Shared);
        }
        let mut pending = state
            .pending
            .clone()
            .ok_or_else(|| DnsError::ResolveFailed("DHCP discovery unavailable".into()))?;
        drop(state);
        pending
            .wait_for(Option::is_some)
            .await
            .ok()
            .and_then(|result| result.clone())
            .ok_or_else(|| DnsError::ResolveFailed("DHCP discovery interrupted".into()))?
            .map_err(DnsError::Shared)
    }
}

struct Interface {
    address: V4IfAddr,
    mac: Vec<u8>,
}

fn find_interface(name: &str) -> Result<Interface, DnsError> {
    let interface = NetworkInterface::show()
        .map_err(|error| DnsError::ResolveFailed(error.to_string()))?
        .into_iter()
        .find(|interface| interface.name == name)
        .ok_or_else(|| DnsError::ResolveFailed(format!("DHCP interface {name} not found")))?;
    let address = interface
        .addr
        .into_iter()
        .find_map(|address| match address {
            Addr::V4(address) if !address.ip.is_link_local() => Some(address),
            _ => None,
        })
        .ok_or_else(|| {
            DnsError::ResolveFailed(format!("no usable IPv4 address on DHCP interface {name}"))
        })?;
    let mut mac = match interface.mac_addr.as_deref().filter(|mac| !mac.is_empty()) {
        Some(mac) => mac
            .split(':')
            .take(16)
            .map(|part| u8::from_str_radix(part, 16))
            .collect::<Result<Vec<_>, _>>()
            .map_err(|error| DnsError::ResolveFailed(format!("invalid MAC on {name}: {error}")))?,
        None => Vec::new(),
    };
    // Go's Linux interface table omits all-zero hardware addresses such as loopback's.
    if cfg!(any(target_os = "linux", target_os = "android")) && mac.iter().all(|&byte| byte == 0) {
        mac.clear();
    }
    Ok(Interface { address, mac })
}

fn listen(address: Ipv4Addr) -> io::Result<UdpSocket> {
    // Mihomo leaves non-global bind addresses to the OS on Linux and Apple targets.
    // Windows and the other fallback targets bind to the chosen interface address.
    let listen_ip = if cfg!(any(target_os = "linux", target_os = "android")) {
        Ipv4Addr::BROADCAST
    } else if cfg!(target_vendor = "apple") {
        Ipv4Addr::UNSPECIFIED
    } else {
        address
    };
    let socket = Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::UDP))?;
    socket.set_reuse_address(true)?;
    #[cfg(any(
        target_vendor = "apple",
        target_os = "android",
        target_os = "dragonfly",
        target_os = "freebsd",
        target_os = "linux",
        target_os = "netbsd",
        target_os = "openbsd"
    ))]
    socket.set_reuse_port(true)?;
    socket.set_broadcast(true)?;
    socket.set_nonblocking(true)?;
    socket.bind(&SocketAddr::from((listen_ip, 68)).into())?;
    UdpSocket::from_std(socket.into())
}

async fn discover(interface: Interface) -> Result<Servers, DnsError> {
    let socket = listen(interface.address.ip)?;
    let mut xid = [0; 4];
    getrandom::fill(&mut xid).map_err(io::Error::other)?;
    let packet = discover_packet(xid, &interface.mac);
    socket.send_to(&packet, (Ipv4Addr::BROADCAST, 67)).await?;

    let receive = async {
        let mut reply = [0; 576];
        loop {
            let size = socket
                .recv(&mut reply)
                .await
                .map_err(|_| dns_option_not_found())?;
            if let Some(servers) = offer_dns(&reply[..size], xid) {
                return servers;
            }
        }
    };
    timeout(DISCOVERY_TIMEOUT, receive)
        .await
        .map_err(|_| DnsError::ResolveFailed("DHCP not responding".into()))?
}

fn discover_packet(xid: [u8; 4], mac: &[u8]) -> [u8; 300] {
    let mut packet = [0; 300];
    packet[..3].copy_from_slice(&[1, 1, mac.len() as u8]);
    packet[4..8].copy_from_slice(&xid);
    packet[10] = 0x80;
    packet[28..28 + mac.len()].copy_from_slice(mac);
    packet[236..DHCP_OPTIONS].copy_from_slice(&DHCP_COOKIE);
    // DHCP message type Discover, parameter request list (netmask, router, domain, DNS), END.
    let options = [53, 1, 1, 55, 4, 1, 3, 15, 6, 255];
    packet[DHCP_OPTIONS..DHCP_OPTIONS + options.len()].copy_from_slice(&options);
    packet
}

fn offer_dns(packet: &[u8], xid: [u8; 4]) -> Option<Result<Servers, DnsError>> {
    if packet.get(4..8)? != xid || packet.get(236..DHCP_OPTIONS)? != DHCP_COOKIE {
        return None;
    }
    let mut options = packet.get(DHCP_OPTIONS..)?;
    let mut message_type = Vec::new();
    let mut dns = Vec::new();
    loop {
        let (&code, rest) = options.split_first()?;
        options = rest;
        match code {
            0 => continue,
            255 => break,
            _ => {}
        }
        let (&len, rest) = options.split_first()?;
        let (value, rest) = rest.split_at_checked(usize::from(len))?;
        options = rest;
        match code {
            53 => message_type.extend_from_slice(value),
            6 => dns.extend_from_slice(value),
            _ => {}
        }
    }
    if message_type != [2] {
        return None;
    }
    if dns.is_empty() || dns.len() % 4 != 0 {
        return Some(Err(dns_option_not_found()));
    }
    Some(Ok(dns
        .as_chunks::<4>()
        .0
        .iter()
        .map(|bytes| (Ipv4Addr::from(*bytes), 53).into())
        .collect()))
}

fn dns_option_not_found() -> DnsError {
    DnsError::ResolveFailed("DNS option not found".into())
}
