//! Windows unicast interface selection uses opposite byte orders for IPv4 and IPv6.

use std::io;
use std::net::IpAddr;
use std::os::windows::io::AsRawSocket;
use std::ptr;

use socket2::Socket;
use windows_sys::Win32::Networking::WinSock::{
    AF_INET6, IP_UNICAST_IF, IPPROTO_IP, IPPROTO_IPV6, IPV6_UNICAST_IF, SO_PROTOCOL_INFOW,
    SOCK_DGRAM, SOCKET_ERROR, SOL_SOCKET, WSAGetLastError, WSAPROTOCOL_INFOW, getsockopt,
    setsockopt,
};

pub(super) fn bind(socket: &Socket, name: &str, peer: Option<IpAddr>) -> io::Result<()> {
    let index = crate::interfaces::interfaces()?.by_name(name)?.index;
    let info = protocol_info(socket)?;
    let bind6 = set_interface(socket, IPPROTO_IPV6, IPV6_UNICAST_IF, index);
    let bind4 = set_interface(socket, IPPROTO_IP, IP_UNICAST_IF, index.to_be());
    if info.iAddressFamily != i32::from(AF_INET6) {
        return bind4;
    }
    if bind6.is_err()
        && peer.is_some_and(|addr| addr.to_canonical().is_ipv4())
        && info.iSocketType == SOCK_DGRAM
    {
        // Wildcard UDP on a dual-stack socket may target an IPv4-only adapter.
        return bind4;
    }
    bind6
}

// Winsock can answer IPV6_V6ONLY for an IPv4 socket, and getsockname
// requires an address. The provider reports the actual family even before bind.
#[expect(unsafe_code, reason = "read the family of an unbound Winsock socket")]
fn protocol_info(socket: &Socket) -> io::Result<WSAPROTOCOL_INFOW> {
    let mut info = WSAPROTOCOL_INFOW::default();
    let mut len = size_of::<WSAPROTOCOL_INFOW>() as i32;
    // SAFETY: the socket is borrowed, and info is writable for the full
    // WSAPROTOCOL_INFOW length supplied to getsockopt.
    let result = unsafe {
        getsockopt(
            socket.as_raw_socket() as _,
            SOL_SOCKET,
            SO_PROTOCOL_INFOW,
            ptr::from_mut(&mut info).cast(),
            &mut len,
        )
    };
    if result == SOCKET_ERROR {
        // SAFETY: this reads the current thread's Winsock error.
        return Err(io::Error::from_raw_os_error(unsafe { WSAGetLastError() }));
    }
    Ok(info)
}

#[expect(
    unsafe_code,
    reason = "socket2 has no Windows unicast interface option"
)]
fn set_interface(socket: &Socket, level: i32, option: i32, index: u32) -> io::Result<()> {
    // SAFETY: the borrowed socket is open. Winsock copies the four bytes
    // of the DWORD option synchronously and retains no pointer.
    let result = unsafe {
        setsockopt(
            socket.as_raw_socket() as _,
            level,
            option,
            ptr::from_ref(&index).cast(),
            size_of::<u32>() as i32,
        )
    };
    if result == SOCKET_ERROR {
        // SAFETY: this reads the current thread's Winsock error.
        return Err(io::Error::from_raw_os_error(unsafe { WSAGetLastError() }));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dialer::{DialOptions, apply_connect_socket_options};
    use socket2::{Domain, Type};
    use windows_sys::Win32::Networking::WinSock::{AF_INET, WSAEADDRNOTAVAIL};

    fn loopback() -> (DialOptions, u32) {
        let table = crate::interfaces::interfaces().unwrap();
        let loopback = table.by_address("127.0.0.1".parse().unwrap()).unwrap();
        let options = DialOptions {
            interface_name: Some(loopback.name.clone()),
            ..DialOptions::default()
        };
        (options, loopback.index)
    }

    #[expect(unsafe_code, reason = "read the actual per-socket Winsock option")]
    fn selected(socket: &Socket, level: i32, option: i32) -> u32 {
        let mut index = 0u32;
        let mut length = size_of::<u32>() as i32;
        // SAFETY: index is writable for the declared option length.
        let result = unsafe {
            getsockopt(
                socket.as_raw_socket() as _,
                level,
                option,
                ptr::from_mut(&mut index).cast(),
                &mut length,
            )
        };
        assert_eq!(result, 0);
        assert_eq!(length, size_of::<u32>() as i32);
        index
    }

    fn check_ipv4(adapter: &str, options: &DialOptions, index: u32, kind: Type) {
        let raw = Socket::new(Domain::IPV4, kind, None).unwrap();
        let info = protocol_info(&raw).unwrap();
        assert_eq!(info.iAddressFamily, i32::from(AF_INET));
        // Use the two raw setsockopt calls in component/dialer/bind_windows.go.
        let bind6 = set_interface(&raw, IPPROTO_IPV6, IPV6_UNICAST_IF, index);
        let bind4 = set_interface(&raw, IPPROTO_IP, IP_UNICAST_IF, index.to_be());
        let socket = Socket::new(Domain::IPV4, kind, None).unwrap();
        let applied =
            apply_connect_socket_options(&socket, options, "198.19.253.2".parse().unwrap());
        eprintln!(
            "adapter={adapter} index={index} family={} kind={kind:?} v6only={:?} bind6={bind6:?} bind4={bind4:?} applied={applied:?}",
            info.iAddressFamily,
            raw.only_v6()
        );
        if let Err(error) = bind4 {
            // Some Windows providers refuse the loopback interface as an
            // outbound IPv4 route. The same raw operation must also fail.
            assert_eq!(adapter, "loopback");
            assert_eq!(error.raw_os_error(), Some(WSAEADDRNOTAVAIL));
            assert_eq!(applied.unwrap_err().raw_os_error(), error.raw_os_error());
            return;
        }
        applied.unwrap();
        let expected = selected(&raw, IPPROTO_IP, IP_UNICAST_IF);
        let actual = selected(&socket, IPPROTO_IP, IP_UNICAST_IF);
        eprintln!("adapter={adapter} kind={kind:?} raw={expected} applied={actual}");
        // Winsock returns host order on Windows. Wine returns the same
        // network-order DWORD used to set the option.
        assert!(expected == index || expected == index.to_be());
        assert_eq!(actual, expected);
    }

    #[test]
    fn windows_tcp4_loopback_unicast_matches_raw_winsock() {
        let (options, index) = loopback();
        check_ipv4("loopback", &options, index, Type::STREAM);
    }

    #[test]
    fn windows_udp4_loopback_unicast_matches_raw_winsock() {
        let (options, index) = loopback();
        check_ipv4("loopback", &options, index, Type::DGRAM);
    }

    #[tokio::test]
    async fn windows_default_ipv4_interface_matches_raw_winsock_for_tcp_and_udp() {
        use crate::interfaces::auto_detect::{InterfaceMonitor, find_interface};
        let monitor = InterfaceMonitor::start("mahoro-test".to_owned(), true, |_| {})
            .await
            .unwrap();
        let name = find_interface(Some("198.19.253.2".parse().unwrap())).unwrap();
        if name != "<invalid>" {
            let table = crate::interfaces::interfaces().unwrap();
            let interface = table.by_name(&name).unwrap();
            assert!(!interface.flags.contains(getifs::Flags::LOOPBACK));
            for kind in [Type::STREAM, Type::DGRAM] {
                check_ipv4("default", &DialOptions::default(), interface.index, kind);
            }
        } else {
            eprintln!("No active IPv4 default route");
        }
        monitor.close().await;
    }

    #[test]
    fn windows_ipv6_unicast_interface_uses_native_byte_order() {
        let (options, index) = loopback();
        for kind in [Type::STREAM, Type::DGRAM] {
            let socket = Socket::new(Domain::IPV6, kind, None).unwrap();
            apply_connect_socket_options(&socket, &options, "2001:db8::2".parse().unwrap())
                .unwrap();
            assert_eq!(selected(&socket, IPPROTO_IPV6, IPV6_UNICAST_IF), index);
        }
    }

    #[test]
    fn windows_dual_stack_udp_can_bind_an_ipv4_only_adapter() {
        let (options, index) = loopback();
        let socket = Socket::new(Domain::IPV6, Type::DGRAM, None).unwrap();
        socket.set_only_v6(false).unwrap();
        crate::dialer::apply_listener_socket_options(
            &socket,
            &options,
            None,
            Some("198.19.253.2:53".parse().unwrap()),
        )
        .unwrap();
        let actual = selected(&socket, IPPROTO_IP, IP_UNICAST_IF);
        eprintln!("adapter=loopback dual-stack UDP index={index} applied={actual}");
        assert!(actual == index || actual == index.to_be());
    }
}
