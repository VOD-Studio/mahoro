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
fn executable(pid: u32) -> io::Result<PathBuf> {
    resolve_executable(executable_from_proc_info(pid), || {
        executable_from_proc_args(pid)
    })
}

#[cfg(any(target_os = "macos", test))]
fn resolve_executable(
    primary: io::Result<PathBuf>,
    fallback: impl FnOnce() -> io::Result<PathBuf>,
) -> io::Result<PathBuf> {
    if let Ok(path) = &primary
        && !path.as_os_str().is_empty()
    {
        return primary;
    }
    // proc_pidpath resolves the path from the process's vnode, which fails once the running
    // binary has been replaced and unlinked (e.g. by a self-updater). KERN_PROCARGS2 still
    // holds the path the process was started with.
    if let Ok(path) = fallback()
        && !path.as_os_str().is_empty()
    {
        return Ok(path);
    }
    primary
}

#[cfg(target_os = "macos")]
#[expect(
    unsafe_code,
    reason = "Darwin resolves a process ID to its executable via libproc"
)]
fn executable_from_proc_info(pid: u32) -> io::Result<PathBuf> {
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

#[cfg(target_os = "macos")]
fn executable_from_proc_args(pid: u32) -> io::Result<PathBuf> {
    let mut mib = [libc::CTL_KERN, libc::KERN_PROCARGS2, pid as libc::c_int];
    let buffer = super::sysctl::read_mib(&mut mib)?;
    let path = parse_proc_args_exec_path(&buffer)?;
    Ok(super::sysctl::executable_path(path))
}

/// Extracts `exec_path` from a `KERN_PROCARGS2` buffer, which starts with an
/// `i32` `argc` followed by the NUL-terminated executable path.
#[cfg(any(target_os = "macos", test))]
fn parse_proc_args_exec_path(buf: &[u8]) -> io::Result<&[u8]> {
    let rest = buf
        .get(4..)
        .filter(|rest| !rest.is_empty())
        .ok_or_else(not_found)?;
    let end = rest.iter().position(|&b| b == 0).unwrap_or(rest.len());
    if end == 0 {
        return Err(not_found());
    }
    Ok(&rest[..end])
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

    #[test]
    fn proc_args_parser_extracts_exec_path_and_rejects_short_or_empty_buffers() {
        let mut buf = 2_i32.to_ne_bytes().to_vec();
        buf.extend_from_slice(b"/Applications/Example.app/Contents/MacOS/Example\0\0arg0\0");
        assert_eq!(
            parse_proc_args_exec_path(&buf).unwrap(),
            b"/Applications/Example.app/Contents/MacOS/Example"
        );

        let mut unterminated = 1_i32.to_ne_bytes().to_vec();
        unterminated.extend_from_slice(b"/usr/local/bin/tool");
        assert_eq!(
            parse_proc_args_exec_path(&unterminated).unwrap(),
            b"/usr/local/bin/tool"
        );

        for invalid in [&[][..], &[1, 0, 0, 0][..], &[1, 0, 0, 0, 0][..]] {
            assert_eq!(
                parse_proc_args_exec_path(invalid).unwrap_err().kind(),
                io::ErrorKind::NotFound
            );
        }
    }

    #[test]
    fn executable_resolution_falls_back_to_proc_args_on_error_or_empty_path() {
        assert_eq!(
            resolve_executable(Ok(PathBuf::from("/bin/primary")), || {
                panic!("fallback must not run when proc_pidpath succeeds")
            })
            .unwrap(),
            PathBuf::from("/bin/primary")
        );
        assert_eq!(
            resolve_executable(Err(io::ErrorKind::NotFound.into()), || {
                Ok(PathBuf::from("/bin/fallback"))
            })
            .unwrap(),
            PathBuf::from("/bin/fallback")
        );
        assert_eq!(
            resolve_executable(Ok(PathBuf::new()), || Ok(PathBuf::from("/bin/fallback"))).unwrap(),
            PathBuf::from("/bin/fallback")
        );
        assert_eq!(
            resolve_executable(Err(io::ErrorKind::PermissionDenied.into()), || {
                Err(io::ErrorKind::NotFound.into())
            })
            .unwrap_err()
            .kind(),
            io::ErrorKind::PermissionDenied
        );
    }
}
