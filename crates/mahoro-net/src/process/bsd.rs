use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

#[cfg(any(all(target_os = "freebsd", target_arch = "x86_64"), test))]
mod freebsd;
#[cfg(any(target_os = "macos", test))]
mod macos;
#[cfg(any(
    target_os = "macos",
    all(target_os = "freebsd", target_arch = "x86_64")
))]
mod sysctl;

#[cfg(all(target_os = "freebsd", target_arch = "x86_64"))]
pub(super) use freebsd::find_process;
#[cfg(target_os = "macos")]
pub(super) use macos::find_process;

#[derive(Clone, Copy, Eq, PartialEq)]
enum Transport {
    Tcp,
    Udp,
}

impl Transport {
    #[cfg(any(
        target_os = "macos",
        all(target_os = "freebsd", target_arch = "x86_64")
    ))]
    fn parse(network: &str) -> io::Result<Self> {
        match network {
            "tcp" => Ok(Self::Tcp),
            "udp" => Ok(Self::Udp),
            _ => Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid network",
            )),
        }
    }
}

struct LocalAddress {
    port: usize,
    family: usize,
    v4: usize,
}

impl LocalAddress {
    fn read(&self, row: &[u8], ipv4: bool, port: u16) -> Option<IpAddr> {
        if u16::from_be_bytes(row.get(self.port..)?.first_chunk().copied()?) != port {
            return None;
        }
        let family = row[self.family];
        let address = match ipv4 {
            true if family & 1 != 0 => {
                IpAddr::from(Ipv4Addr::from(*row.get(self.v4..)?.first_chunk::<4>()?))
            }
            false if family & 2 != 0 => IpAddr::from(Ipv6Addr::from(
                *row.get(self.v4 - 12..)?.first_chunk::<16>()?,
            )),
            _ => return None,
        };
        Some(address.to_canonical())
    }
}

fn not_found() -> io::Error {
    io::Error::new(io::ErrorKind::NotFound, "process not found")
}

#[cfg(all(
    test,
    any(
        target_os = "macos",
        all(target_os = "freebsd", target_arch = "x86_64")
    )
))]
mod tests {
    use std::io;
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, TcpListener, TcpStream, UdpSocket};

    #[test]
    fn finds_current_executable_for_tcp_and_udp_loopback() -> io::Result<()> {
        let executable = std::env::current_exe()?.canonicalize()?;
        for address in [
            IpAddr::from(Ipv4Addr::LOCALHOST),
            IpAddr::from(Ipv6Addr::LOCALHOST),
        ] {
            let listener = TcpListener::bind((address, 0))?;
            let client = TcpStream::connect(listener.local_addr()?)?;
            let udp = UdpSocket::bind((address, 0))?;
            for (network, port) in [
                ("tcp", client.local_addr()?.port()),
                ("udp", udp.local_addr()?.port()),
            ] {
                let (uid, owner) = super::find_process(network, address, port)?;
                assert_eq!(uid, 0);
                assert_eq!(owner.canonicalize()?, executable);
            }
        }
        Ok(())
    }
}
