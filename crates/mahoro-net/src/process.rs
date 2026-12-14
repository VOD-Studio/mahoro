//! Local socket ownership lookup for process-based routing.

use std::io;
use std::net::IpAddr;
use std::path::PathBuf;

#[cfg(target_os = "android")]
mod android;
#[cfg(any(target_os = "android", all(test, target_os = "linux")))]
pub mod android_packages;
#[cfg(any(
    target_os = "macos",
    all(target_os = "freebsd", target_arch = "x86_64"),
    test
))]
mod bsd;
#[cfg(any(target_os = "linux", target_os = "android"))]
mod linux;
#[cfg(windows)]
mod windows;

/// Whether this build can find the process that owns a socket.
pub const SUPPORTED: bool = cfg!(any(
    target_os = "linux",
    target_os = "android",
    target_os = "macos",
    all(target_os = "freebsd", target_arch = "x86_64"),
    windows
));

/// Finds the UID and executable path or Android process name for this source socket.
pub fn find_process(network: &str, address: IpAddr, port: u16) -> io::Result<(u32, PathBuf)> {
    #[cfg(any(target_os = "linux", target_os = "android"))]
    {
        linux::find_process(network, address, port)
    }
    #[cfg(any(
        target_os = "macos",
        all(target_os = "freebsd", target_arch = "x86_64")
    ))]
    {
        bsd::find_process(network, address, port)
    }
    #[cfg(windows)]
    {
        windows::find_process(network, address, port)
    }
    #[cfg(not(any(
        target_os = "linux",
        target_os = "android",
        target_os = "macos",
        all(target_os = "freebsd", target_arch = "x86_64"),
        windows
    )))]
    {
        let _ = (network, address, port);
        Err(io::ErrorKind::Unsupported.into())
    }
}
