//! C interface declared in `android/mahoro.h`.

use std::ffi::{CStr, CString, c_char};
use std::io;
use std::os::fd::AsRawFd;
use std::os::unix::ffi::OsStrExt;
use std::panic::catch_unwind;
use std::sync::Arc;

use super::{owner_resolver, protect_result};

type Protect = extern "C" fn(i32) -> i32;
type Owner = extern "C" fn(i32, *const c_char, u16, *const c_char, u16, *mut c_char, usize) -> i32;

/// Starts an embedded Android daemon, returning zero or a negative errno.
///
/// # Safety
///
/// `home` must point to a terminated string, `config` must be readable for
/// `length` bytes, and both callbacks must remain callable until stop returns.
/// The callbacks must honor the ownership and buffer limits in mahoro.h.
#[expect(unsafe_code, reason = "checked C ABI input slices and exported symbol")]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn mahoro_android_start(
    home: *const c_char,
    config: *const u8,
    length: usize,
    tun_fd: i32,
    protect: Option<Protect>,
    owner: Option<Owner>,
) -> i32 {
    catch_unwind(|| {
        let Some(protect) = protect else {
            return -libc::EINVAL;
        };
        if home.is_null() || config.is_null() || length == 0 || length > isize::MAX as usize {
            return -libc::EINVAL;
        }
        // SAFETY: the host lends these two non-null buffers for the duration
        // of this call. Copy both before handing ownership to the worker.
        let home = unsafe { CStr::from_ptr(home) };
        let config = unsafe { std::slice::from_raw_parts(config, length) };
        let resolver = owner.map(|owner| {
            owner_resolver(move |protocol, source, destination| {
                let src = CString::new(source.ip().to_string())?;
                let dst = CString::new(destination.ip().to_string())?;
                let mut package = [0_u8; 256];
                let uid = owner(
                    protocol,
                    src.as_ptr(),
                    source.port(),
                    dst.as_ptr(),
                    destination.port(),
                    package.as_mut_ptr().cast(),
                    package.len(),
                );
                let name = CStr::from_bytes_until_nul(&package)
                    .map_err(|_| io::ErrorKind::InvalidData)?
                    .to_str()
                    .map_err(|_| io::ErrorKind::InvalidData)?;
                Ok((uid, name.to_owned()))
            })
        });
        super::start(
            std::ffi::OsStr::from_bytes(home.to_bytes()).into(),
            config.to_vec(),
            tun_fd,
            Arc::new(move |socket| protect_result(protect(socket.as_raw_fd()) != 0)),
            resolver,
        )
    })
    .unwrap_or(-libc::EIO)
}

/// Stops the embedded daemon and waits for all its callbacks to return.
#[expect(unsafe_code, reason = "unique C ABI export")]
#[unsafe(no_mangle)]
pub extern "C" fn mahoro_android_stop() -> i32 {
    catch_unwind(super::stop).unwrap_or(-libc::EIO)
}

/// Atomically replace the Android host's system DNS endpoints.
///
/// # Safety
///
/// For nonzero `count`, `servers` must point to an array of `count` readable
/// pointers to NUL-terminated strings for the duration of this call.
#[expect(unsafe_code, reason = "checked C ABI array and string pointers")]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn mahoro_android_update_system_dns(
    servers: *const *const c_char,
    count: usize,
) -> i32 {
    catch_unwind(|| {
        let mut addresses = Vec::new();
        if count != 0 {
            if servers.is_null() || count > isize::MAX as usize / size_of::<*const c_char>() {
                return -libc::EINVAL;
            }
            // SAFETY: the host lends the checked array and each non-null string
            // through this call. Only parsed numeric endpoints are retained.
            for &server in unsafe { std::slice::from_raw_parts(servers, count) } {
                if server.is_null() {
                    return -libc::EINVAL;
                }
                // SAFETY: the host guarantees termination for each borrowed string.
                let text = unsafe { CStr::from_ptr(server) };
                let Some(address) = text.to_str().ok().and_then(|s| s.parse().ok()) else {
                    return -libc::EINVAL;
                };
                addresses.push(address);
            }
        }
        mahoro_dns::update_system_dns(addresses);
        0
    })
    .unwrap_or(-libc::EIO)
}

/// Flush cached answers and release pooled resolver connections.
#[expect(unsafe_code, reason = "unique C ABI export")]
#[unsafe(no_mangle)]
pub extern "C" fn mahoro_android_flush_dns() -> i32 {
    catch_unwind(super::flush_dns).unwrap_or(-libc::EIO)
}
