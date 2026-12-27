use std::ffi::{CStr, OsStr, c_void};
use std::io;
use std::os::unix::ffi::OsStrExt;
use std::path::PathBuf;
use std::ptr;

#[expect(
    unsafe_code,
    reason = "BSD exposes socket ownership tables through sysctlbyname"
)]
pub(super) fn read(name: &CStr) -> io::Result<Vec<u8>> {
    read_with(|output, len| {
        // SAFETY: name is NUL-terminated. read_with provides a valid length pointer and either
        // a null output for a size query or writable storage of the stated length.
        unsafe { libc::sysctlbyname(name.as_ptr(), output, len, ptr::null_mut(), 0) }
    })
}

#[cfg(target_os = "macos")]
#[expect(
    unsafe_code,
    reason = "macOS falls back to KERN_PROCARGS2 via numeric sysctl MIB"
)]
pub(super) fn read_mib(mib: &mut [libc::c_int]) -> io::Result<Vec<u8>> {
    read_with(|output, len| {
        // SAFETY: mib is a valid initialized slice of MIB components. read_with provides a valid
        // length pointer and either a null output or writable storage of the stated length.
        unsafe {
            libc::sysctl(
                mib.as_mut_ptr(),
                mib.len() as libc::c_uint,
                output,
                len,
                ptr::null_mut(),
                0,
            )
        }
    })
}

#[cfg(all(target_os = "freebsd", target_arch = "x86_64"))]
#[expect(
    unsafe_code,
    reason = "FreeBSD looks up executable paths by numeric sysctl MIB"
)]
pub(super) fn read_mib(mib: &[libc::c_int; 4]) -> io::Result<Vec<u8>> {
    read_with(|output, len| {
        // SAFETY: mib holds exactly four initialized components. read_with provides a valid
        // length pointer and either a null output or writable storage of the stated length.
        unsafe { libc::sysctl(mib.as_ptr(), 4, output, len, ptr::null(), 0) }
    })
}

fn read_with(mut get: impl FnMut(*mut c_void, &mut usize) -> libc::c_int) -> io::Result<Vec<u8>> {
    // A PCB or file table may grow between the size query and the fetch.
    for _ in 0..3 {
        let mut length = 0;
        if get(ptr::null_mut(), &mut length) != 0 {
            return Err(io::Error::last_os_error());
        }
        if length == 0 {
            return Ok(Vec::new());
        }

        let mut output = vec![0; length];
        if get(output.as_mut_ptr().cast(), &mut length) == 0 {
            output.truncate(length);
            return Ok(output);
        }
        let error = io::Error::last_os_error();
        if error.raw_os_error() != Some(libc::ENOMEM) {
            return Err(error);
        }
    }
    Err(io::Error::from_raw_os_error(libc::ENOMEM))
}

pub(super) fn os_release_major() -> Option<u32> {
    let release = read(c"kern.osrelease").ok()?;
    let release = release.strip_suffix(&[0]).unwrap_or(&release);
    let major = release.split(|byte| *byte == b'.').next()?;
    std::str::from_utf8(major).ok()?.parse().ok()
}

pub(super) fn executable_path(output: &[u8]) -> PathBuf {
    PathBuf::from(OsStr::from_bytes(
        output.split(|byte| *byte == 0).next().unwrap_or_default(),
    ))
}
