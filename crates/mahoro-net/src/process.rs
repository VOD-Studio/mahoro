//! Local socket ownership lookup for process-based routing.

use std::io;
use std::net::IpAddr;
use std::path::PathBuf;

#[cfg(target_os = "linux")]
mod linux;

/// Finds the UID and executable path for the process that owns this source socket.
pub fn find_process(network: &str, address: IpAddr, port: u16) -> io::Result<(u32, PathBuf)> {
    #[cfg(target_os = "linux")]
    {
        linux::find_process(network, address, port)
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (network, address, port);
        Err(io::ErrorKind::Unsupported.into())
    }
}
