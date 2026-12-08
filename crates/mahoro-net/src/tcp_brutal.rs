//! TCP Brutal socket options on Linux kernels that provide the congestion algorithm.

use std::io;

use tokio::net::TcpStream;

#[cfg(any(target_os = "linux", target_os = "android"))]
use std::os::fd::{AsFd, OwnedFd};

#[cfg(any(target_os = "linux", target_os = "android"))]
use crate::sockopt::set_tcp_bytes;

pub const AVAILABLE: bool = cfg!(any(target_os = "linux", target_os = "android"));

pub struct BrutalSocket {
    #[cfg(any(target_os = "linux", target_os = "android"))]
    socket: OwnedFd,
}

impl BrutalSocket {
    #[cfg(any(target_os = "linux", target_os = "android"))]
    pub fn capture(stream: &TcpStream) -> io::Result<Self> {
        Ok(Self {
            socket: stream.as_fd().try_clone_to_owned()?,
        })
    }

    #[cfg(not(any(target_os = "linux", target_os = "android")))]
    pub fn capture(_: &TcpStream) -> io::Result<Self> {
        Err(io::ErrorKind::Unsupported.into())
    }

    #[cfg(any(target_os = "linux", target_os = "android"))]
    pub fn configure(&self, send_rate: u64) -> Result<(), String> {
        const TCP_BRUTAL_PARAMS: libc::c_int = 23301;
        const CWND_GAIN: u32 = 20;
        set_tcp_bytes(&self.socket, libc::TCP_CONGESTION, b"brutal").map_err(|error| {
            format!(
                "setsockopt IPPROTO_TCP TCP_CONGESTION brutal: {}: please make sure you have installed the tcp-brutal kernel module",
                errno_text(error)
            )
        })?;
        // The extension accepts a packed native-endian u64 rate and u32 window gain.
        let mut options = [0u8; 12];
        options[..8].copy_from_slice(&send_rate.to_ne_bytes());
        options[8..].copy_from_slice(&CWND_GAIN.to_ne_bytes());
        set_tcp_bytes(&self.socket, TCP_BRUTAL_PARAMS, &options).map_err(|error| {
            format!(
                "setsockopt IPPROTO_TCP TCP_BRUTAL_PARAMS: {}",
                errno_text(error)
            )
        })
    }

    #[cfg(not(any(target_os = "linux", target_os = "android")))]
    pub fn configure(&self, _: u64) -> Result<(), String> {
        Err("TCP Brutal is only supported on Linux".to_owned())
    }
}

#[cfg(any(target_os = "linux", target_os = "android"))]
fn errno_text(error: io::Error) -> String {
    match error.raw_os_error() {
        Some(code) => nix::errno::Errno::from_raw(code)
            .desc()
            .to_ascii_lowercase(),
        None => error.to_string(),
    }
}
