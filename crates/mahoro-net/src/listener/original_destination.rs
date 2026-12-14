//! Original TCP destination lookup for the BSD paths in listener/redir.

#[cfg(any(target_os = "freebsd", target_vendor = "apple"))]
use std::{io, net::SocketAddr, os::fd::AsRawFd};

#[cfg(any(target_os = "freebsd", target_vendor = "apple"))]
use tokio::net::TcpStream;

/// The pinned FreeBSD implementation asks the IP stack for option 80, just
/// like the Linux implementation. If unsupported, the listener closes this
/// connection. In particular PF NAT state is not queried on FreeBSD.
#[cfg(target_os = "freebsd")]
#[expect(
    unsafe_code,
    reason = "socket2 exposes original_dst only on Linux and Android"
)]
pub fn original_tcp_destination(stream: &TcpStream, local: SocketAddr) -> io::Result<SocketAddr> {
    const ORIGINAL_DST: libc::c_int = 80;
    let (level, size) = if local.ip().to_canonical().is_ipv4() {
        (libc::IPPROTO_IP, size_of::<libc::sockaddr_in>())
    } else {
        (libc::IPPROTO_IPV6, size_of::<libc::sockaddr_in6>())
    };
    // SAFETY: try_init supplies zeroed sockaddr_storage and a writable length.
    // The kernel may write only the selected sockaddr size; we reject partial
    // or oversized values before returning the storage to socket2.
    let (_, address) = unsafe {
        socket2::SockAddr::try_init(|address, len| {
            *len = size as libc::socklen_t;
            if libc::getsockopt(stream.as_raw_fd(), level, ORIGINAL_DST, address.cast(), len) < 0 {
                return Err(io::Error::last_os_error());
            }
            if *len as usize != size {
                return Err(io::ErrorKind::InvalidData.into());
            }
            Ok(())
        })
    }?;
    let target = address.as_socket().ok_or(io::ErrorKind::InvalidData)?;
    Ok(SocketAddr::new(target.ip(), target.port()))
}

#[cfg(any(target_vendor = "apple", test))]
mod pf {
    use std::net::{IpAddr, SocketAddr};

    // Darwin's pfioc_natlook uses four pf_addr values, four pf_state_xport
    // unions, then address family, protocol, protocol variant and direction.
    #[repr(C, align(4))]
    #[derive(Default)]
    pub(super) struct NatLookup {
        addresses: [[u8; 16]; 4],
        ports: [[u8; 4]; 4],
        family: u8,
        protocol: u8,
        variant: u8,
        direction: u8,
    }

    // _IOWR('D', 23, struct pfioc_natlook)
    pub(super) const DIOCNATLOOK: u32 =
        0xc000_0000 | ((size_of::<NatLookup>() as u32) << 16) | (b'D' as u32) << 8 | 23;

    impl NatLookup {
        pub(super) fn tcp(peer: SocketAddr, local: SocketAddr) -> Self {
            let mut request = Self {
                family: 2,    // AF_INET, including for a dual-stack listener
                protocol: 6,  // IPPROTO_TCP
                direction: 2, // PF_OUT
                ..Self::default()
            };
            for (index, address) in [peer, local].into_iter().enumerate() {
                match address.ip() {
                    IpAddr::V4(ip) => request.addresses[index][..4].copy_from_slice(&ip.octets()),
                    IpAddr::V6(ip) => request.addresses[index] = ip.octets(),
                }
                request.ports[index][..2].copy_from_slice(&address.port().to_be_bytes());
            }
            request
        }

        pub(super) fn destination(&self) -> SocketAddr {
            let [a, b, c, d, ..] = self.addresses[3];
            let [hi, lo, ..] = self.ports[3];
            SocketAddr::from(([a, b, c, d], u16::from_be_bytes([hi, lo])))
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        #[test]
        fn darwin_nat_lookup_uses_kernel_layout_and_network_byte_order() {
            assert_eq!(size_of::<NatLookup>(), 84);
            assert_eq!(std::mem::offset_of!(NatLookup, ports), 64);
            assert_eq!(std::mem::offset_of!(NatLookup, direction), 83);
            assert_eq!(DIOCNATLOOK, 0xc054_4417);
            let mut request = NatLookup::tcp(
                SocketAddr::from(([192, 0, 2, 1], 0x1234)),
                SocketAddr::from(([127, 0, 0, 1], 0x5678)),
            );
            assert_eq!(&request.addresses[0][..4], &[192, 0, 2, 1]);
            assert_eq!(&request.addresses[1][..4], &[127, 0, 0, 1]);
            assert_eq!(request.ports[0], [0x12, 0x34, 0, 0]);
            assert_eq!(request.ports[1], [0x56, 0x78, 0, 0]);
            assert_eq!(
                (
                    request.family,
                    request.protocol,
                    request.variant,
                    request.direction
                ),
                (2, 6, 0, 2)
            );
            request.addresses[3][..4].copy_from_slice(&[203, 0, 113, 7]);
            request.ports[3][..2].copy_from_slice(&[1, 187]);
            assert_eq!(
                request.destination(),
                SocketAddr::from(([203, 0, 113, 7], 443))
            );
        }

        #[test]
        fn darwin_dual_stack_query_keeps_all_sixteen_mapped_bytes() {
            let mapped = std::net::Ipv4Addr::LOCALHOST.to_ipv6_mapped();
            let v6 = std::net::Ipv6Addr::LOCALHOST;
            let request = NatLookup::tcp(SocketAddr::from((mapped, 3)), SocketAddr::from((v6, 7)));
            assert_eq!(request.addresses[0], mapped.octets());
            assert_eq!(request.addresses[1], v6.octets());
            assert_eq!(request.family, 2);
        }
    }
}

#[cfg(target_vendor = "apple")]
#[expect(unsafe_code, reason = "Darwin exposes PF state through DIOCNATLOOK")]
pub fn original_tcp_destination(stream: &TcpStream, local: SocketAddr) -> io::Result<SocketAddr> {
    let device = std::fs::File::open("/dev/pf")?;
    let mut request = pf::NatLookup::tcp(stream.peer_addr()?, local);
    // SAFETY: the request number includes the exact size of this initialized
    // C-compatible buffer. Both it and the device remain live for the ioctl.
    let result =
        unsafe { libc::ioctl(device.as_raw_fd(), pf::DIOCNATLOOK.into(), &raw mut request) };
    if result < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(request.destination())
}
