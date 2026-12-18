//! Discover DNS servers from DHCPv4 offers without acquiring a lease.

use std::collections::HashMap;
use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use ipnet::IpNet;
use mahoro_net::interfaces::interfaces;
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
    address: Option<IpNet>,
    result: Option<DiscoveryResult>,
    pending: Option<watch::Receiver<Option<DiscoveryResult>>>,
}

impl DhcpClient {
    async fn servers(self: &Arc<Self>, name: &str) -> Result<Servers, DnsError> {
        let mut state = self.0.lock().await;
        #[cfg(feature = "embed")]
        if crate::resolver::scoped_request() {
            if state
                .checked_at
                .is_some_and(|time| time.elapsed() < INTERFACE_TTL)
                && let Some(result) = &state.result
            {
                return result.clone().map_err(DnsError::Shared);
            }
            // 不加入或启动共享的后台发现。取消时 discover 持有的套接字随之释放。
            drop(state);
            let name = name.to_owned();
            let interface = tokio::task::spawn_blocking(move || find_interface(&name))
                .await
                .map_err(io::Error::other)??;
            return discover(interface).await;
        }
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
    address: IpNet,
    mac: Vec<u8>,
}

fn find_interface(name: &str) -> Result<Interface, DnsError> {
    let snapshot = interfaces()?;
    let interface = snapshot.by_name(name)?;
    Ok(Interface {
        address: interface.pick_address(false, None)?,
        mac: interface.hardware_addr.clone(),
    })
}

fn listen(address: IpAddr) -> io::Result<UdpSocket> {
    // Mihomo leaves non-global bind addresses to the OS on Linux and Apple targets.
    // Windows and the other fallback targets bind to the chosen interface address.
    let listen_ip = if cfg!(any(target_os = "linux", target_os = "android")) {
        Ipv4Addr::BROADCAST.into()
    } else if cfg!(target_vendor = "apple") {
        Ipv4Addr::UNSPECIFIED.into()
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
    mahoro_net::dialer::apply_socket_protection(&socket)?;
    socket.bind(&SocketAddr::from((listen_ip, 68)).into())?;
    UdpSocket::from_std(socket.into())
}

async fn discover(interface: Interface) -> Result<Servers, DnsError> {
    let socket = listen(interface.address.addr())?;
    let mut xid = [0; 4];
    getrandom::fill(&mut xid).map_err(io::Error::other)?;
    let packet = discover_packet(xid, &interface.mac);
    socket.send_to(&packet, (Ipv4Addr::BROADCAST, 67)).await?;

    let receive = async {
        let mut reply = [0; 576];
        loop {
            let size = match socket.recv(&mut reply).await {
                Ok(size) => size,
                // Windows reports ICMP port-unreachable on unconnected UDP sockets as WSAECONNRESET.
                Err(error) if error.kind() == io::ErrorKind::ConnectionReset => continue,
                Err(_) => return Err(dns_option_not_found()),
            };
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
    let hardware = &mac[..mac.len().min(16)];
    packet[28..28 + hardware.len()].copy_from_slice(hardware);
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

#[cfg(test)]
mod tests {
    use super::*;

    fn build_offer(xid: [u8; 4], options: &[u8]) -> Vec<u8> {
        let mut packet = vec![0u8; DHCP_OPTIONS + options.len()];
        packet[0] = 2; // BOOTREPLY
        packet[4..8].copy_from_slice(&xid);
        packet[236..DHCP_OPTIONS].copy_from_slice(&DHCP_COOKIE);
        packet[DHCP_OPTIONS..].copy_from_slice(options);
        packet
    }

    #[test]
    fn discover_packet_sets_bootrequest_broadcast_mac_and_requested_options() {
        let xid = [0x12, 0x34, 0x56, 0x78];
        let mac = [0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0xee];
        let packet = discover_packet(xid, &mac);
        assert_eq!(&packet[..3], &[1, 1, 6]);
        assert_eq!(&packet[4..8], &xid);
        assert_eq!(packet[10], 0x80);
        assert_eq!(&packet[28..34], &mac);
        assert_eq!(&packet[236..DHCP_OPTIONS], &DHCP_COOKIE);
        assert_eq!(
            &packet[DHCP_OPTIONS..DHCP_OPTIONS + 10],
            &[53, 1, 1, 55, 4, 1, 3, 15, 6, 255]
        );
    }

    #[test]
    fn offer_dns_parses_single_and_multiple_servers_with_padding() {
        let xid = [0xaa, 0xbb, 0xcc, 0xdd];
        let packet = build_offer(
            xid,
            &[
                0, // PAD
                53, 1, 2, // DHCPOFFER
                0, // PAD
                1, 4, 255, 255, 255, 0, // subnet mask (ignored)
                6, 8, 1, 1, 1, 1, 9, 9, 9, 9,   // two DNS servers
                255, // END
            ],
        );
        let servers = offer_dns(&packet, xid).unwrap().unwrap();
        assert_eq!(
            &*servers,
            &[
                SocketAddr::from(([1, 1, 1, 1], 53)),
                SocketAddr::from(([9, 9, 9, 9], 53)),
            ]
        );
    }

    #[test]
    fn offer_dns_ignores_mismatched_xid_bad_cookie_and_non_offer() {
        let xid = [1, 2, 3, 4];
        let wrong_xid = build_offer([1, 2, 3, 5], &[53, 1, 2, 6, 4, 8, 8, 8, 8, 255]);
        assert!(offer_dns(&wrong_xid, xid).is_none());

        let mut bad_cookie = build_offer(xid, &[53, 1, 2, 6, 4, 8, 8, 8, 8, 255]);
        bad_cookie[236] = 0;
        assert!(offer_dns(&bad_cookie, xid).is_none());

        let ack = build_offer(xid, &[53, 1, 5, 6, 4, 8, 8, 8, 8, 255]);
        assert!(offer_dns(&ack, xid).is_none());

        let truncated = build_offer(xid, &[53, 1, 2, 6, 8, 1, 1, 1, 1]);
        assert!(offer_dns(&truncated, xid).is_none());
    }

    #[test]
    fn offer_dns_rejects_missing_or_malformed_dns_option() {
        let xid = [9, 8, 7, 6];
        let missing = build_offer(xid, &[53, 1, 2, 255]);
        assert!(matches!(
            offer_dns(&missing, xid),
            Some(Err(DnsError::ResolveFailed(_)))
        ));

        let non_multiple_of_four = build_offer(xid, &[53, 1, 2, 6, 3, 8, 8, 8, 255]);
        assert!(matches!(
            offer_dns(&non_multiple_of_four, xid),
            Some(Err(DnsError::ResolveFailed(_)))
        ));
    }
}
