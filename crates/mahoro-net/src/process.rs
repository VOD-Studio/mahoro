//! Local socket ownership lookup for process-based routing.

use std::io;
use std::net::IpAddr;
use std::path::PathBuf;

#[cfg(target_os = "linux")]
mod linux;
#[cfg(windows)]
mod windows;

/// Whether this build can find the process that owns a socket.
pub const SUPPORTED: bool = cfg!(any(target_os = "linux", windows));

/// Finds the UID and executable path for the process that owns this source socket.
pub fn find_process(network: &str, address: IpAddr, port: u16) -> io::Result<(u32, PathBuf)> {
    #[cfg(target_os = "linux")]
    {
        linux::find_process(network, address, port)
    }
    #[cfg(windows)]
    {
        windows::find_process(network, address, port)
    }
    #[cfg(not(any(target_os = "linux", windows)))]
    {
        let _ = (network, address, port);
        Err(io::ErrorKind::Unsupported.into())
    }
}
