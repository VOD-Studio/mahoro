use std::fs;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::os::fd::AsRawFd;
use std::os::unix::fs::MetadataExt;
use std::path::PathBuf;
use std::time::Duration;

use nix::sys::socket::{
    AddressFamily, MsgFlags, NetlinkAddr, SockFlag, SockProtocol, SockType, connect, recv, send,
    socket,
};
use socket2::SockRef;

// Linux UAPI <linux/netlink.h>, <linux/inet_diag.h> and <linux/sock_diag.h>.
const HEADER_LEN: usize = 16;
const REQUEST_LEN: usize = 56;
const RESPONSE_LEN: usize = 72;
const SOCK_DIAG_BY_FAMILY: u16 = 20;
const SEQUENCE: u32 = 1;

#[derive(Clone, Copy)]
pub(super) struct SocketOwner {
    pub(super) uid: u32,
    pub(super) inode: u32,
}

pub(super) fn find_process(
    network: &str,
    address: IpAddr,
    port: u16,
) -> io::Result<(u32, PathBuf)> {
    let owner = socket_owner(network, address, port);
    #[cfg(target_os = "android")]
    let owner = super::android::prefer_socket_owner(owner, network, address, port);
    let owner = owner?;
    let path = process_executable(owner);
    #[cfg(target_os = "android")]
    let path = path.or_else(|error| {
        if owner.uid == 0 {
            Err(error)
        } else {
            super::android::process_by_uid(owner.uid)
        }
    });
    Ok((owner.uid, path?))
}

fn socket_owner(network: &str, address: IpAddr, port: u16) -> io::Result<SocketOwner> {
    let protocol = if network.starts_with("tcp") {
        libc::IPPROTO_TCP as u8
    } else if network.starts_with("udp") {
        libc::IPPROTO_UDP as u8
    } else {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid network",
        ));
    };
    let fd = socket(
        AddressFamily::Netlink,
        SockType::Raw,
        SockFlag::SOCK_CLOEXEC,
        SockProtocol::NetlinkSockDiag,
    )?;
    SockRef::from(&fd).set_read_timeout(Some(Duration::from_secs(2)))?;
    connect(fd.as_raw_fd(), &NetlinkAddr::new(0, 0))?;

    let request = diagnostic_request(address, port, protocol);
    if send(fd.as_raw_fd(), &request, MsgFlags::empty())? != request.len() {
        return Err(io::ErrorKind::WriteZero.into());
    }

    let mut buffer = vec![0; 8192];
    let mut exact = None;
    let mut fallback = None;
    loop {
        let length = recv(
            fd.as_raw_fd(),
            &mut buffer,
            MsgFlags::MSG_PEEK | MsgFlags::MSG_TRUNC,
        )?;
        if length == 0 {
            return Err(io::ErrorKind::UnexpectedEof.into());
        }
        if length > buffer.len() {
            buffer.resize(length, 0);
        }
        let length = recv(fd.as_raw_fd(), &mut buffer, MsgFlags::empty())?;
        let mut messages = &buffer[..length];
        while !messages.is_empty() {
            let header = messages
                .first_chunk::<HEADER_LEN>()
                .ok_or(io::ErrorKind::InvalidData)?;
            let size = native_u32(header, 0) as usize;
            if size < HEADER_LEN || native_u32(header, 8) != SEQUENCE {
                return Err(io::ErrorKind::InvalidData.into());
            }
            let payload = messages
                .get(HEADER_LEN..size)
                .ok_or(io::ErrorKind::InvalidData)?;
            let kind = u16::from_ne_bytes(header[4..6].try_into().unwrap());
            let flags = u16::from_ne_bytes(header[6..8].try_into().unwrap());
            if flags & libc::NLM_F_DUMP_INTR as u16 != 0 {
                return Err(io::Error::new(
                    io::ErrorKind::Interrupted,
                    "socket diagnostic dump interrupted",
                ));
            }
            match i32::from(kind) {
                libc::NLMSG_DONE => {
                    if !payload.is_empty() {
                        check_status(payload)?;
                    }
                    return exact.or(fallback).ok_or_else(|| {
                        io::Error::new(io::ErrorKind::NotFound, "process not found")
                    });
                }
                libc::NLMSG_ERROR => check_status(payload)?,
                kind if kind == i32::from(SOCK_DIAG_BY_FAMILY) && payload.len() >= RESPONSE_LEN => {
                    let owner = SocketOwner {
                        uid: native_u32(payload, 64),
                        inode: native_u32(payload, 68),
                    };
                    fallback = Some(owner);
                    if exact.is_none() && response_matches(payload, address, port) {
                        exact = Some(owner);
                    }
                }
                _ => {}
            }
            messages = &messages[size.next_multiple_of(4).min(messages.len())..];
        }
    }
}

fn diagnostic_request(address: IpAddr, port: u16, protocol: u8) -> [u8; HEADER_LEN + REQUEST_LEN] {
    let mut request = [0; HEADER_LEN + REQUEST_LEN];
    request[..4].copy_from_slice(&((HEADER_LEN + REQUEST_LEN) as u32).to_ne_bytes());
    request[4..6].copy_from_slice(&SOCK_DIAG_BY_FAMILY.to_ne_bytes());
    request[6..8].copy_from_slice(&((libc::NLM_F_REQUEST | libc::NLM_F_DUMP) as u16).to_ne_bytes());
    request[8..12].copy_from_slice(&SEQUENCE.to_ne_bytes());
    let body = &mut request[HEADER_LEN..];
    body[0] = match address {
        IpAddr::V4(ip) => {
            body[12..16].copy_from_slice(&ip.octets());
            libc::AF_INET as u8
        }
        IpAddr::V6(ip) => {
            body[12..28].copy_from_slice(&ip.octets());
            libc::AF_INET6 as u8
        }
    };
    body[1] = protocol;
    body[4..8].fill(0xff); // All TCP states.
    body[8..10].copy_from_slice(&port.to_be_bytes());
    body[48..56].fill(0xff); // INET_DIAG_NOCOOKIE.
    request
}

fn response_matches(response: &[u8], address: IpAddr, port: u16) -> bool {
    let address_matches = match i32::from(response[0]) {
        libc::AF_INET => IpAddr::from(Ipv4Addr::from(
            <[u8; 4]>::try_from(&response[8..12]).unwrap(),
        )),
        libc::AF_INET6 => IpAddr::from(Ipv6Addr::from(
            <[u8; 16]>::try_from(&response[8..24]).unwrap(),
        )),
        _ => return false,
    }
    .to_canonical()
        == address.to_canonical();
    address_matches && response[4..6] == port.to_be_bytes()
}

fn native_u32(bytes: &[u8], offset: usize) -> u32 {
    u32::from_ne_bytes(bytes[offset..offset + 4].try_into().unwrap())
}

fn check_status(payload: &[u8]) -> io::Result<()> {
    let errno = i32::from_ne_bytes(*payload.first_chunk().ok_or(io::ErrorKind::InvalidData)?);
    match errno {
        0 => Ok(()),
        errno if errno < 0 => Err(io::Error::from_raw_os_error(errno.saturating_neg())),
        _ => Err(io::ErrorKind::InvalidData.into()),
    }
}

fn process_executable(owner: SocketOwner) -> io::Result<PathBuf> {
    let socket = format!("socket:[{}]", owner.inode);
    for process in processes()? {
        let info = match process.metadata() {
            Ok(info) => info,
            // /proc can lose a PID between the directory read and this stat.
            Err(error) if error.kind() == io::ErrorKind::NotFound => continue,
            Err(error) => return Err(error),
        };
        if info.uid() != owner.uid {
            continue;
        }
        let path = process.path();
        let Ok(descriptors) = fs::read_dir(path.join("fd")) else {
            continue;
        };
        for fd in descriptors.flatten() {
            if fs::read_link(fd.path()).is_ok_and(|target| target.as_os_str() == socket.as_str()) {
                #[cfg(target_os = "android")]
                return super::android::read_process_name(&path);
                #[cfg(not(target_os = "android"))]
                return fs::read_link(path.join("exe"));
            }
        }
    }
    Err(io::Error::new(
        io::ErrorKind::NotFound,
        format!(
            "process of uid({}),inode({}) not found",
            owner.uid, owner.inode
        ),
    ))
}

pub(super) fn processes() -> io::Result<Vec<fs::DirEntry>> {
    let mut processes = Vec::new();
    for entry in fs::read_dir("/proc")? {
        let entry = entry?;
        if entry
            .file_name()
            .as_encoded_bytes()
            .iter()
            .all(u8::is_ascii_digit)
            && entry.file_type()?.is_dir()
        {
            processes.push(entry);
        }
    }
    processes.sort_unstable_by_key(fs::DirEntry::file_name);
    Ok(processes)
}
