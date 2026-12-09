use std::fs::{self, File};
use std::io::{self, BufRead, BufReader};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};

use super::linux::{SocketOwner, processes};

pub(super) fn prefer_socket_owner(
    netlink: io::Result<SocketOwner>,
    network: &str,
    address: IpAddr,
    port: u16,
) -> io::Result<SocketOwner> {
    match netlink {
        Ok(owner) if owner.uid != 0 => Ok(owner),
        Ok(owner) => Ok(proc_net_owner(network, address, port)
            .ok()
            .filter(|candidate| candidate.uid != 0)
            .unwrap_or(owner)),
        Err(_) => proc_net_owner(network, address, port),
    }
}

fn proc_net_owner(network: &str, address: IpAddr, port: u16) -> io::Result<SocketOwner> {
    let paths = if network.starts_with("tcp") {
        ["/proc/net/tcp", "/proc/net/tcp6"]
    } else if network.starts_with("udp") {
        ["/proc/net/udp", "/proc/net/udp6"]
    } else {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid network",
        ));
    };
    let address = address.to_canonical();
    let mut best = None;
    for (path, ipv6) in paths.into_iter().zip([false, true]) {
        let target = match (address, ipv6) {
            (IpAddr::V4(ip), true) => IpAddr::V6(ip.to_ipv6_mapped()),
            (IpAddr::V6(_), false) => continue,
            _ => address,
        };
        let Ok(file) = File::open(path) else {
            continue;
        };
        if let Ok(Some((owner, exact))) = search_table(BufReader::new(file), target, port) {
            if exact {
                return Ok(owner);
            }
            prefer_nonzero_uid(&mut best, owner);
        }
    }
    best.ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "process not found"))
}

fn search_table(
    reader: impl BufRead,
    target: IpAddr,
    port: u16,
) -> io::Result<Option<(SocketOwner, bool)>> {
    let mut best = None;
    for line in reader.lines().skip(1) {
        let line = line?;
        let mut fields = line.split_ascii_whitespace();
        let Some((local, local_port)) = fields
            .nth(1)
            .and_then(|value| parse_address(value, target.is_ipv6()))
        else {
            continue;
        };
        if local_port != port {
            continue;
        }
        // The kernel table has UID at column 7 and inode at column 9.
        let Some(uid) = fields.nth(5).and_then(|value| value.parse::<u32>().ok()) else {
            continue;
        };
        let Some(inode) = fields.nth(1).and_then(|value| value.parse::<u32>().ok()) else {
            continue;
        };
        let owner = SocketOwner { uid, inode };
        if local == target {
            return Ok(Some((owner, true)));
        }
        if inode != 0 {
            // A TUN source address can differ from the socket's local address.
            prefer_nonzero_uid(&mut best, owner);
        }
    }
    Ok(best.map(|owner| (owner, false)))
}

fn prefer_nonzero_uid(best: &mut Option<SocketOwner>, owner: SocketOwner) {
    if best.is_none_or(|current| current.uid == 0 && owner.uid != 0) {
        *best = Some(owner);
    }
}

fn parse_address(value: &str, ipv6: bool) -> Option<(IpAddr, u16)> {
    let (hex, port) = value.split_once(':')?;
    let port = u16::from_str_radix(port, 16).ok()?;
    // Procfs prints each 32-bit word in host byte order, including IPv6.
    let address = if ipv6 {
        let (words, remaining) = hex.as_bytes().as_chunks::<8>();
        if words.len() != 4 || !remaining.is_empty() {
            return None;
        }
        let mut octets = [0; 16];
        for (out, word) in octets.as_chunks_mut::<4>().0.iter_mut().zip(words) {
            *out = u32::from_str_radix(std::str::from_utf8(word).ok()?, 16)
                .ok()?
                .to_ne_bytes();
        }
        Ipv6Addr::from(octets).into()
    } else {
        if hex.len() != 8 {
            return None;
        }
        Ipv4Addr::from(u32::from_str_radix(hex, 16).ok()?.to_ne_bytes()).into()
    };
    Some((address, port))
}

pub(super) fn process_by_uid(uid: u32) -> io::Result<PathBuf> {
    for process in processes()? {
        if process.metadata().is_ok_and(|info| info.uid() == uid)
            && let Ok(name) = read_process_name(&process.path())
        {
            return Ok(name);
        }
    }
    Err(io::Error::new(
        io::ErrorKind::NotFound,
        format!("no process found with uid {uid}"),
    ))
}

pub(super) fn read_process_name(path: &Path) -> io::Result<PathBuf> {
    let command_line = fs::read(path.join("cmdline"))?;
    let text = String::from_utf8_lossy(&command_line);
    let text = text.trim_matches(' ');
    let end = text
        .find(|character: char| character.is_control() || character.is_whitespace())
        .unwrap_or(text.len());
    let executable = &text[..end];
    let name = if executable.is_empty() {
        "."
    } else if executable.bytes().all(|byte| byte == b'/') {
        "/"
    } else {
        executable
            .trim_end_matches('/')
            .rsplit('/')
            .next()
            .unwrap_or(".")
    };
    Ok(PathBuf::from(name))
}

#[cfg(test)]
mod tests {
    use std::net::{TcpListener, TcpStream, UdpSocket};
    use std::os::fd::AsRawFd;

    use super::*;

    #[test]
    fn proc_table_prefers_exact_addresses_and_usable_port_matches() {
        let port = 10_000;
        let exact = Ipv4Addr::LOCALHOST;
        let aliases = [
            (Ipv4Addr::UNSPECIFIED, 0, 31),
            (Ipv4Addr::new(127, 0, 0, 2), 2001, 0),
            (Ipv4Addr::new(127, 0, 0, 3), 2002, 32),
            (exact, 0, 0),
        ];
        let mut table =
            "sl local_address rem_address st tx_queue tr retrnsmt uid timeout inode\n".to_owned();
        for (address, uid, inode) in aliases {
            use std::fmt::Write;
            let word = u32::from_ne_bytes(address.octets());
            writeln!(
                table,
                "0: {word:08X}:{port:04X} 00000000:0000 01 0:0 0:0 0 {uid} 0 {inode}"
            )
            .unwrap();
        }
        let (owner, matched_address) = search_table(table.as_bytes(), exact.into(), port)
            .unwrap()
            .unwrap();
        assert_eq!((owner.uid, owner.inode, matched_address), (0, 0, true));
        let other_address = Ipv4Addr::new(192, 0, 2, 10);
        let (owner, matched_address) = search_table(table.as_bytes(), other_address.into(), port)
            .unwrap()
            .unwrap();
        assert_eq!((owner.uid, owner.inode, matched_address), (2002, 32, false));
    }

    #[test]
    fn proc_net_fallback_finds_owned_sockets() {
        let uid = fs::metadata("/proc/self").unwrap().uid();
        for address in [
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            IpAddr::V6(Ipv6Addr::LOCALHOST),
        ] {
            let listener = TcpListener::bind((address, 0)).unwrap();
            let client = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
            let udp = UdpSocket::bind((address, 0)).unwrap();
            for (network, port, fd) in [
                (
                    "tcp",
                    client.local_addr().unwrap().port(),
                    client.as_raw_fd(),
                ),
                ("udp", udp.local_addr().unwrap().port(), udp.as_raw_fd()),
            ] {
                let owner = prefer_socket_owner(
                    Err(io::ErrorKind::PermissionDenied.into()),
                    network,
                    address,
                    port,
                )
                .unwrap();
                let fd_target = fs::read_link(format!("/proc/self/fd/{fd}")).unwrap();
                assert_eq!(owner.uid, uid);
                assert_eq!(
                    fd_target,
                    PathBuf::from(format!("socket:[{}]", owner.inode))
                );
                if uid != 0 {
                    let unknown = SocketOwner { uid: 0, inode: 0 };
                    let resolved =
                        prefer_socket_owner(Ok(unknown), network, address, port).unwrap();
                    assert_eq!((resolved.uid, resolved.inode), (uid, owner.inode));
                }
            }
            let target = match address {
                IpAddr::V4(_) => "192.0.2.10",
                IpAddr::V6(_) => "2001:db8::10",
            };
            let port_only = proc_net_owner(
                "udp",
                target.parse().unwrap(),
                udp.local_addr().unwrap().port(),
            )
            .unwrap();
            let exact = proc_net_owner("udp", address, udp.local_addr().unwrap().port()).unwrap();
            assert_eq!((port_only.uid, port_only.inode), (exact.uid, exact.inode));
        }
    }
}
