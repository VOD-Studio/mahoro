use std::io;
use std::net::IpAddr;
use std::path::PathBuf;

use super::{LocalAddress, Transport, not_found};

#[cfg(target_os = "macos")]
pub(in crate::process) fn find_process(
    network: &str,
    address: IpAddr,
    port: u16,
) -> io::Result<(u32, PathBuf)> {
    use std::sync::OnceLock;

    use super::sysctl;

    static DARWIN_MAJOR: OnceLock<u32> = OnceLock::new();
    let transport = Transport::parse(network)?;
    let name = match transport {
        Transport::Tcp => c"net.inet.tcp.pcblist_n",
        Transport::Udp => c"net.inet.udp.pcblist_n",
    };
    let major = *DARWIN_MAJOR.get_or_init(|| sysctl::os_release_major().unwrap_or_default());
    let table = sysctl::read(name)?;
    let path = owner_path(&table, major, transport, address, port, executable)?;
    Ok((0, path))
}

fn owner_path(
    table: &[u8],
    major: u32,
    transport: Transport,
    address: IpAddr,
    port: u16,
    mut executable: impl FnMut(u32) -> io::Result<PathBuf>,
) -> io::Result<PathBuf> {
    // PCB snapshot records follow a 24-byte xinpgen header. The combined records grew
    // in Darwin 22. TCP records append the aligned xtcpcb_n to the socket fields.
    let base_size = if major >= 22 { 408 } else { 384 };
    let row_size = base_size + if transport == Transport::Tcp { 208 } else { 0 };
    let fields = LocalAddress {
        port: 18,
        family: 44,
        v4: 76,
    };
    let ipv4 = address.is_ipv4();
    let table = table.get(24..).unwrap_or_default();
    let mut wildcard_path = None;
    for row in table.chunks_exact(row_size) {
        let Some(local) = fields.read(row, ipv4, port) else {
            continue;
        };
        // The socket data starts 104 bytes into the combined record.
        let owner = u32::from_ne_bytes(row[172..176].try_into().unwrap());
        if local == address {
            return executable(owner);
        }
        if transport == Transport::Udp && local.is_unspecified() {
            wildcard_path = executable(owner)
                .ok()
                .filter(|path| !path.as_os_str().is_empty());
        }
    }
    wildcard_path.ok_or_else(not_found)
}

#[cfg(target_os = "macos")]
#[expect(
    unsafe_code,
    reason = "Darwin resolves a process ID to its executable via libproc"
)]
fn executable(pid: u32) -> io::Result<PathBuf> {
    const PATH_BYTES: u32 = 1024;
    let mut buffer = [0u8; PATH_BYTES as usize];
    // SAFETY: the caller-owned output array is writable for PATH_BYTES bytes.
    let length =
        unsafe { libc::proc_pidpath(pid as libc::c_int, buffer.as_mut_ptr().cast(), PATH_BYTES) };
    if length <= 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(super::sysctl::executable_path(&buffer))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{Ipv4Addr, Ipv6Addr};

    fn snapshot(row_size: usize, rows: &[(IpAddr, u16, u32)]) -> Vec<u8> {
        let mut table = vec![0u8; 24 + row_size * rows.len() + 24];
        for (row, (address, port, pid)) in table[24..].chunks_exact_mut(row_size).zip(rows) {
            row[18..20].copy_from_slice(&port.to_be_bytes());
            match address {
                IpAddr::V4(address) => {
                    row[44] = 1;
                    row[76..80].copy_from_slice(&address.octets());
                }
                IpAddr::V6(address) => {
                    row[44] = 2;
                    row[64..80].copy_from_slice(&address.octets());
                }
            }
            row[172..176].copy_from_slice(&pid.to_ne_bytes());
        }
        table
    }

    #[test]
    fn newer_udp_records_prefer_exact_owner_and_fall_back_to_same_family() {
        let address = IpAddr::from(Ipv4Addr::LOCALHOST);
        let rows = [
            (IpAddr::from(Ipv4Addr::UNSPECIFIED), 123, 1),
            (IpAddr::from(Ipv6Addr::UNSPECIFIED), 123, 2),
            (address, 789, 3),
            (address, 123, 4),
        ];
        let executable = |pid: u32| Ok(PathBuf::from(pid.to_string()));
        assert_eq!(
            owner_path(
                &snapshot(408, &rows),
                22,
                Transport::Udp,
                address,
                123,
                executable
            )
            .unwrap(),
            PathBuf::from("4")
        );
        assert_eq!(
            owner_path(
                &snapshot(408, &rows[..3]),
                22,
                Transport::Udp,
                address,
                123,
                executable
            )
            .unwrap(),
            PathBuf::from("1")
        );
    }

    #[test]
    fn older_tcp_records_require_exact_address_and_propagate_process_errors() {
        let address = IpAddr::from(Ipv6Addr::LOCALHOST);
        let rows = [
            (IpAddr::from(Ipv6Addr::UNSPECIFIED), 123, 1),
            (address, 123, 4),
        ];
        let executable = |pid| {
            if pid == 4 {
                Err(io::ErrorKind::PermissionDenied.into())
            } else {
                panic!("TCP must skip wildcard addresses")
            }
        };
        assert_eq!(
            owner_path(
                &snapshot(592, &rows),
                21,
                Transport::Tcp,
                address,
                123,
                executable
            )
            .unwrap_err()
            .kind(),
            io::ErrorKind::PermissionDenied
        );
        assert_eq!(
            owner_path(
                &snapshot(592, &rows[..1]),
                21,
                Transport::Tcp,
                address,
                123,
                executable
            )
            .unwrap_err()
            .kind(),
            io::ErrorKind::NotFound
        );
    }
}
