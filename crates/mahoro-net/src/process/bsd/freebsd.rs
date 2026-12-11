use std::io;
use std::net::IpAddr;

use super::{LocalAddress, Transport, not_found};

#[cfg(all(target_os = "freebsd", target_arch = "x86_64"))]
pub(in crate::process) fn find_process(
    network: &str,
    address: IpAddr,
    port: u16,
) -> io::Result<(u32, std::path::PathBuf)> {
    use std::sync::OnceLock;

    use super::sysctl;

    static LAYOUT: OnceLock<Option<Layout>> = OnceLock::new();
    let layout = LAYOUT
        .get_or_init(|| sysctl::os_release_major().and_then(Layout::new))
        .as_ref()
        .ok_or_else(|| {
            io::Error::new(io::ErrorKind::Unsupported, "not support on this platform")
        })?;
    let transport = Transport::parse(network)?;
    let name = match transport {
        Transport::Tcp => c"net.inet.tcp.pcblist",
        Transport::Udp => c"net.inet.udp.pcblist",
    };
    let table = sysctl::read(name)?;
    let socket = layout.socket(&table, transport, address, port)?;
    let files = sysctl::read(c"kern.file")?;
    let pid = layout.pid(&files, socket)?;
    let path = sysctl::read_mib(&[
        libc::CTL_KERN,
        libc::KERN_PROC,
        libc::KERN_PROC_PATHNAME,
        pid as libc::c_int,
    ])?;
    Ok((0, sysctl::executable_path(&path)))
}

struct Layout {
    header_size: usize,
    tcp_size: usize,
    udp_size: usize,
    udp_offset: usize,
    local: LocalAddress,
    socket_offset: usize,
    file_size: usize,
}

impl Layout {
    fn new(major: u32) -> Option<Self> {
        match major {
            11 => Some(Self {
                header_size: 32,
                tcp_size: 1304,
                udp_size: 632,
                udp_offset: 8,
                local: LocalAddress {
                    port: 198,
                    family: 116,
                    v4: 228,
                },
                socket_offset: 88,
                file_size: 80,
            }),
            12..=15 => Some(Self {
                header_size: 64,
                tcp_size: 744,
                udp_size: 400,
                udp_offset: 0,
                local: LocalAddress {
                    port: 254,
                    family: 392,
                    v4: 284,
                },
                socket_offset: 16,
                file_size: 128,
            }),
            _ => None,
        }
    }

    fn socket(
        &self,
        table: &[u8],
        transport: Transport,
        address: IpAddr,
        port: u16,
    ) -> io::Result<[u8; 8]> {
        let (size, offset) = match transport {
            Transport::Tcp => (self.tcp_size, 8),
            Transport::Udp => (self.udp_size, self.udp_offset),
        };
        let table = table.get(self.header_size..).unwrap_or_default();
        let record = table
            .chunks_exact(size)
            .map(|row| &row[offset..])
            .find(|record| self.local.read(record, address.is_ipv4(), port) == Some(address))
            .ok_or_else(not_found)?;
        // xso_so is an opaque socket identifier that also appears in the file table.
        Ok(record[self.socket_offset..][..8].try_into().unwrap())
    }

    fn pid(&self, files: &[u8], socket: [u8; 8]) -> io::Result<u32> {
        let record = files
            .chunks_exact(self.file_size)
            .find(|record| record[56..64] == socket)
            .ok_or_else(not_found)?;
        Ok(u32::from_ne_bytes(record[8..12].try_into().unwrap()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{Ipv4Addr, Ipv6Addr};

    #[test]
    fn resolves_socket_and_file_records_across_both_kernel_layouts() {
        let port = 0x1234u16;
        let socket = 0x87654321abcdefu64.to_ne_bytes();
        for (
            major,
            header,
            tcp,
            udp,
            udp_offset,
            port_offset,
            family,
            v4,
            socket_offset,
            file_size,
        ) in [
            (11, 32, 1304, 632, 8, 198, 116, 228, 88, 80),
            (15, 64, 744, 400, 0, 254, 392, 284, 16, 128),
        ] {
            let layout = Layout::new(major).unwrap();
            for (transport, size, offset) in
                [(Transport::Tcp, tcp, 8), (Transport::Udp, udp, udp_offset)]
            {
                for address in [
                    IpAddr::from(Ipv4Addr::LOCALHOST),
                    IpAddr::from(Ipv6Addr::LOCALHOST),
                ] {
                    let mut table = vec![0u8; header + size + header];
                    let record = &mut table[header + offset..header + size];
                    record[port_offset..][..2].copy_from_slice(&port.to_be_bytes());
                    match address {
                        IpAddr::V4(address) => {
                            record[family] = 1;
                            record[v4..][..4].copy_from_slice(&address.octets());
                        }
                        IpAddr::V6(address) => {
                            record[family] = 2;
                            record[v4 - 12..][..16].copy_from_slice(&address.octets());
                        }
                    }
                    record[socket_offset..][..8].copy_from_slice(&socket);
                    assert_eq!(
                        layout.socket(&table, transport, address, port).unwrap(),
                        socket
                    );
                    assert_eq!(
                        layout
                            .socket(&table, transport, address, 1)
                            .unwrap_err()
                            .kind(),
                        io::ErrorKind::NotFound
                    );
                }
            }
            let mut files = vec![0u8; 2 * file_size];
            files[file_size + 56..][..8].copy_from_slice(&socket);
            files[file_size + 8..][..4].copy_from_slice(&1234u32.to_ne_bytes());
            assert_eq!(layout.pid(&files, socket).unwrap(), 1234);
            assert_eq!(
                layout
                    .pid(&files[..files.len() - 1], socket)
                    .unwrap_err()
                    .kind(),
                io::ErrorKind::NotFound
            );
        }
        assert!(Layout::new(10).is_none());
        assert!(Layout::new(16).is_none());
    }
}
