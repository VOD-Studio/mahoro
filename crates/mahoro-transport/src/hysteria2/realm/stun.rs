use std::collections::HashSet;
use std::future::Future;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::time::Duration;

use futures_util::future::try_join_all;
use tokio::time::{Instant, timeout_at};

use super::Datagram;

const MAGIC: [u8; 4] = 0x2112_A442_u32.to_be_bytes();
const HEADER: usize = 20;
const XOR_MAPPED_ADDRESS: u16 = 0x0020;
const RETRY_TIMEOUTS: [Duration; 3] = [
    Duration::from_millis(500),
    Duration::from_secs(2),
    Duration::from_secs(4),
];

type TransactionId = [u8; 12];

/// Resolves configured STUN targets with the proxy server DNS policy supplied by the caller.
pub async fn resolve_stun_servers<F>(
    servers: &[String],
    ipv4: bool,
    ipv6: bool,
    resolve: impl Fn(String, bool, bool) -> F + Send + Sync,
) -> io::Result<Vec<SocketAddr>>
where
    F: Future<Output = io::Result<Vec<IpAddr>>> + Send,
{
    let resolve = &resolve;
    let lists = try_join_all(servers.iter().map(|server| async move {
        let (host, port) = split_server(server);
        let port = port.parse::<u16>().map_err(|error| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("resolve STUN port: {port}: {error}"),
            )
        })?;
        let addresses = if let Ok(ip) = host.parse::<IpAddr>() {
            vec![ip.to_canonical()]
        } else {
            resolve(host.to_owned(), ipv4, ipv6)
                .await
                .map_err(|error| context(error, &format!("resolve STUN server: {server}")))?
        };
        Ok::<_, io::Error>(
            addresses
                .into_iter()
                .map(|ip| ip.to_canonical())
                .filter_map(|ip| {
                    ((ip.is_ipv4() && ipv4) || (ip.is_ipv6() && ipv6))
                        .then_some(SocketAddr::new(ip, port))
                })
                .collect::<Vec<_>>(),
        )
    }))
    .await?;
    let addresses: Vec<_> = lists.into_iter().flatten().collect();
    if addresses.is_empty() {
        return Err(io::Error::other("no STUN servers resolved"));
    }
    Ok(addresses)
}

fn split_server(server: &str) -> (&str, &str) {
    if let Some((host, port)) = server.rsplit_once(':') {
        if let Some(host) = host
            .strip_prefix('[')
            .and_then(|host| host.strip_suffix(']'))
        {
            return (host, port);
        }
        if !host.contains([':', '[', ']']) {
            return (host, port);
        }
    }
    (server, "3478")
}

/// Discovers the mapped addresses of the socket that will also be used for peer traffic.
/// Call before starting another reader on the socket.
pub async fn discover(
    socket: &impl Datagram,
    servers: &[SocketAddr],
) -> io::Result<Vec<SocketAddr>> {
    if servers.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "no STUN servers",
        ));
    }
    let mut pending = HashSet::with_capacity(servers.len());
    let requests: Vec<_> = servers
        .iter()
        .map(|&server| {
            let mut id = rand::random::<TransactionId>();
            while !pending.insert(id) {
                id = rand::random();
            }
            (server, id, binding_request(id))
        })
        .collect();
    let mut last_error = None;
    let mut addresses = Vec::new();
    let mut seen = HashSet::new();
    let mut buffer = [0; 1500];
    for wait in RETRY_TIMEOUTS {
        if pending.is_empty() {
            break;
        }
        for (server, id, request) in &requests {
            if pending.contains(id)
                && let Err(error) = socket.send_to(request, *server).await
            {
                last_error = Some(context(error, &format!("send STUN request to {server}")));
            }
        }

        let deadline = Instant::now() + wait;
        while !pending.is_empty() && Instant::now() < deadline {
            let Ok(result) = timeout_at(deadline, socket.recv_from(&mut buffer)).await else {
                break;
            };
            let (len, _) = result.map_err(|error| context(error, "read STUN response"))?;
            let Some(message) = Message::parse(&buffer[..len]) else {
                continue;
            };
            if pending.remove(&message.id)
                && let Some(address) = message.mapped_address()
                && seen.insert(address)
            {
                addresses.push(address);
            }
        }
    }
    if addresses.is_empty() {
        return Err(last_error.unwrap_or_else(|| {
            io::Error::new(io::ErrorKind::TimedOut, "no STUN responses received")
        }));
    }
    Ok(addresses)
}

fn context(error: io::Error, text: &str) -> io::Error {
    io::Error::new(error.kind(), format!("{text}: {error}"))
}

fn binding_request(id: TransactionId) -> [u8; HEADER] {
    let mut request = [0; HEADER];
    request[1] = 1;
    request[4..8].copy_from_slice(&MAGIC);
    request[8..].copy_from_slice(&id);
    request
}

pub(super) fn is_message(packet: &[u8]) -> bool {
    packet.len() >= HEADER && packet[4..8] == MAGIC
}

struct Message<'a> {
    id: TransactionId,
    attributes: &'a [u8],
}

impl<'a> Message<'a> {
    fn parse(packet: &'a [u8]) -> Option<Self> {
        let header = packet.first_chunk::<HEADER>()?;
        if header[4..8] != MAGIC {
            return None;
        }
        let len = u16::from_be_bytes([header[2], header[3]]) as usize;
        Some(Self {
            id: header[8..].try_into().expect("fixed STUN header length"),
            attributes: packet.get(HEADER..HEADER + len)?,
        })
    }

    fn mapped_address(&self) -> Option<SocketAddr> {
        let mut attributes = self.attributes;
        while let Some(&[kind_hi, kind_lo, len_hi, len_lo]) = attributes.first_chunk::<4>() {
            let len = u16::from_be_bytes([len_hi, len_lo]) as usize;
            let (value, remaining) = attributes[4..].split_at_checked(len.next_multiple_of(4))?;
            attributes = remaining;
            if u16::from_be_bytes([kind_hi, kind_lo]) != XOR_MAPPED_ADDRESS {
                continue;
            }
            let value = &value[..len];
            let &[_, family, port_hi, port_lo] = value.first_chunk::<4>()?;
            let port = u16::from_be_bytes([port_hi ^ MAGIC[0], port_lo ^ MAGIC[1]]);
            let ip = &value[4..];
            return match (family, ip.len()) {
                (1, 4) => {
                    let octets = unmask::<4>(ip, MAGIC.into_iter());
                    Some(SocketAddr::new(IpAddr::from(octets), port))
                }
                (2, 16) => {
                    let octets = unmask::<16>(ip, MAGIC.into_iter().chain(self.id));
                    Some(SocketAddr::new(IpAddr::from(octets), port))
                }
                _ => None,
            };
        }
        None
    }
}

fn unmask<const N: usize>(octets: &[u8], mask: impl Iterator<Item = u8>) -> [u8; N] {
    let mut address = [0; N];
    for ((out, &byte), key) in address.iter_mut().zip(octets).zip(mask) {
        *out = byte ^ key;
    }
    address
}
