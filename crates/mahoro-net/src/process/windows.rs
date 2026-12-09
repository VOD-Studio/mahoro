use std::ffi::OsString;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::os::windows::ffi::OsStringExt;
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
use std::path::PathBuf;

use windows_sys::Win32::Foundation::{ERROR_INSUFFICIENT_BUFFER, NO_ERROR};
use windows_sys::Win32::NetworkManagement::IpHelper::{
    GetExtendedTcpTable, GetExtendedUdpTable, MIB_TCP_STATE_ESTAB, TCP_TABLE_OWNER_PID_CONNECTIONS,
    UDP_TABLE_OWNER_PID,
};
use windows_sys::Win32::Networking::WinSock::{AF_INET, AF_INET6};
use windows_sys::Win32::System::Threading::{
    OpenProcess, PROCESS_NAME_WIN32, PROCESS_QUERY_LIMITED_INFORMATION, QueryFullProcessImageNameW,
};

pub(super) fn find_process(
    network: &str,
    address: IpAddr,
    port: u16,
) -> io::Result<(u32, PathBuf)> {
    let tcp = match network {
        "tcp" => true,
        "udp" => false,
        _ => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid network",
            ));
        }
    };
    let address = address.to_canonical();
    let ipv4 = address.is_ipv4();
    let family = u32::from(if ipv4 { AF_INET } else { AF_INET6 });
    let table = transport_table(tcp, family)?;
    let pid = RowLayout::new(tcp, ipv4).owner(&table, address, port)?;
    executable(pid).map(|path| (0, path))
}

#[expect(
    unsafe_code,
    reason = "Win32 IP Helper fills a caller-owned transport table"
)]
fn transport_table(tcp: bool, family: u32) -> io::Result<Vec<u32>> {
    let mut table = vec![0u32; 2];
    loop {
        let capacity = u32::try_from(table.len() * size_of::<u32>())
            .map_err(|_| io::ErrorKind::InvalidData)?;
        let mut size = capacity;
        let buffer = table.as_mut_ptr().cast();
        // SAFETY: buffer is DWORD-aligned and valid for size bytes. Both APIs
        // write the required length back to size when the buffer is too short.
        let result = unsafe {
            if tcp {
                GetExtendedTcpTable(
                    buffer,
                    &mut size,
                    0,
                    family,
                    TCP_TABLE_OWNER_PID_CONNECTIONS,
                    0,
                )
            } else {
                GetExtendedUdpTable(buffer, &mut size, 0, family, UDP_TABLE_OWNER_PID, 0)
            }
        };
        match result {
            NO_ERROR => return Ok(table),
            ERROR_INSUFFICIENT_BUFFER if size > capacity => {
                table.resize((size as usize).div_ceil(size_of::<u32>()), 0);
            }
            error => return Err(io::Error::from_raw_os_error(error as i32)),
        }
    }
}

struct RowLayout {
    words: usize,
    address: usize,
    port: usize,
    pid: usize,
    state: Option<usize>,
}

impl RowLayout {
    fn new(tcp: bool, ipv4: bool) -> Self {
        // Word offsets in the four Win32 MIB_*ROW_OWNER_PID structures.
        let (words, address, port, pid, state) = match (tcp, ipv4) {
            (true, true) => (6, 1, 2, 5, Some(0)),
            (false, true) => (3, 0, 1, 2, None),
            (true, false) => (14, 0, 5, 13, Some(12)),
            (false, false) => (7, 0, 5, 6, None),
        };
        Self {
            words,
            address,
            port,
            pid,
            state,
        }
    }

    fn owner(&self, table: &[u32], address: IpAddr, port: u16) -> io::Result<u32> {
        let (&count, entries) = table.split_first().ok_or(io::ErrorKind::InvalidData)?;
        let count = count as usize;
        if count > entries.len() / self.words {
            return Err(io::ErrorKind::InvalidData.into());
        }

        for row in entries.chunks_exact(self.words).take(count) {
            // Only the low 16 bits of the port word are used, in network order.
            if u16::from_be(row[self.port] as u16) != port
                || self
                    .state
                    .is_some_and(|state| row[state] != MIB_TCP_STATE_ESTAB as u32)
            {
                continue;
            }
            let local = if address.is_ipv4() {
                IpAddr::from(Ipv4Addr::from(row[self.address].to_ne_bytes()))
            } else {
                let mut bytes = [0u8; 16];
                let (chunks, _) = bytes.as_chunks_mut::<4>();
                for (output, word) in chunks.iter_mut().zip(&row[self.address..][..4]) {
                    *output = word.to_ne_bytes();
                }
                IpAddr::from(Ipv6Addr::from(bytes)).to_canonical()
            };
            // Unconnected UDP sockets may be bound to the wildcard address.
            if local == address || (self.state.is_none() && local.is_unspecified()) {
                return Ok(row[self.pid]);
            }
        }
        Err(io::Error::new(io::ErrorKind::NotFound, "process not found"))
    }
}

#[expect(
    unsafe_code,
    reason = "Win32 provides the full image path for the socket owner"
)]
fn executable(pid: u32) -> io::Result<PathBuf> {
    match pid {
        0 => return Ok(PathBuf::from(":System Idle Process")),
        4 => return Ok(PathBuf::from(":System")),
        _ => {}
    }
    // SAFETY: OpenProcess takes scalar arguments and returns an owned handle or null.
    let handle = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
    if handle.is_null() {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: The non-null handle returned by OpenProcess is exclusively owned here.
    let handle = unsafe { OwnedHandle::from_raw_handle(handle) };
    let mut output = vec![0u16; 32_768];
    let mut length = output.len() as u32;
    // SAFETY: The handle stays open and output has room for length UTF-16 units.
    let success = unsafe {
        QueryFullProcessImageNameW(
            handle.as_raw_handle(),
            PROCESS_NAME_WIN32,
            output.as_mut_ptr(),
            &mut length,
        )
    };
    if success == 0 {
        return Err(io::Error::last_os_error());
    }
    output.truncate(length as usize);
    Ok(PathBuf::from(OsString::from_wide(&output)))
}
