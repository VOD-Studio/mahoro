//! Process memory reporting for the External Controller.

use std::io;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ProcessMemory {
    pub rss: u64,
    pub vms: u64,
}

#[cfg(any(target_os = "linux", target_os = "android"))]
pub fn process_memory(pid: u32) -> io::Result<ProcessMemory> {
    use std::{env, fs, path::PathBuf};

    let proc = env::var_os("HOST_PROC")
        .filter(|path| !path.is_empty())
        .map_or_else(|| PathBuf::from("/proc"), PathBuf::from);
    let statm = fs::read_to_string(proc.join(pid.to_string()).join("statm"))?;
    let page_size = page_size()?;
    let mut fields = statm.split(' ');
    let mut field = || {
        fields
            .next()
            .and_then(|value| value.parse::<u64>().ok())
            .map(|pages| pages.wrapping_mul(page_size))
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "invalid process statm"))
    };
    Ok(ProcessMemory {
        vms: field()?,
        rss: field()?,
    })
}

#[cfg(any(
    target_os = "linux",
    target_os = "android",
    target_os = "freebsd",
    target_os = "openbsd"
))]
#[expect(unsafe_code, reason = "sysconf provides the OS page size")]
fn page_size() -> io::Result<u64> {
    // SAFETY: _SC_PAGESIZE requires neither a pointer nor an initialized handle.
    let size = unsafe { libc::sysconf(libc::_SC_PAGESIZE) };
    if size <= 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(size as u64)
}

#[cfg(target_os = "macos")]
#[expect(
    unsafe_code,
    reason = "Darwin process memory is returned by proc_pidinfo"
)]
pub fn process_memory(pid: u32) -> io::Result<ProcessMemory> {
    let mut info = std::mem::MaybeUninit::<libc::proc_taskinfo>::uninit();
    let width = size_of::<libc::proc_taskinfo>() as libc::c_int;
    // SAFETY: The buffer is writable and aligned. The kernel receives its exact length.
    let bytes = unsafe {
        libc::proc_pidinfo(
            pid as libc::c_int,
            libc::PROC_PIDTASKINFO,
            0,
            info.as_mut_ptr().cast(),
            width,
        )
    };
    if bytes <= 0 {
        return Err(io::Error::last_os_error());
    }
    if bytes != width {
        return Err(io::ErrorKind::InvalidData.into());
    }
    // SAFETY: PROC_PIDTASKINFO wrote a complete record of integer fields.
    let info = unsafe { info.assume_init() };
    Ok(ProcessMemory {
        rss: info.pti_resident_size,
        vms: info.pti_virtual_size,
    })
}

#[cfg(target_os = "freebsd")]
#[expect(
    unsafe_code,
    reason = "FreeBSD process memory is returned by KERN_PROC_PID"
)]
pub fn process_memory(pid: u32) -> io::Result<ProcessMemory> {
    let mib = [
        libc::CTL_KERN,
        libc::KERN_PROC,
        libc::KERN_PROC_PID,
        pid as _,
    ];
    let mut info = std::mem::MaybeUninit::<libc::kinfo_proc>::zeroed();
    let mut size = size_of::<libc::kinfo_proc>();
    // SAFETY: sysctl reads the MIB and writes at most size bytes into the record.
    let result = unsafe {
        libc::sysctl(
            mib.as_ptr(),
            mib.len() as _,
            info.as_mut_ptr().cast(),
            &mut size,
            std::ptr::null(),
            0,
        )
    };
    if result != 0 {
        return Err(io::Error::last_os_error());
    }
    if size != size_of::<libc::kinfo_proc>() {
        return Err(io::ErrorKind::InvalidData.into());
    }
    // SAFETY: KERN_PROC_PID returned a complete C process record.
    let info = unsafe { info.assume_init() };
    Ok(ProcessMemory {
        rss: (info.ki_rssize as u64).wrapping_mul(page_size()?),
        vms: info.ki_size as u64,
    })
}

#[cfg(target_os = "openbsd")]
#[expect(
    unsafe_code,
    reason = "OpenBSD process memory is returned by KERN_PROC_PID"
)]
pub fn process_memory(pid: u32) -> io::Result<ProcessMemory> {
    let mut size = size_of::<libc::kinfo_proc>();
    let mib = [
        libc::CTL_KERN,
        libc::KERN_PROC,
        libc::KERN_PROC_PID,
        pid as _,
        size as _,
        1,
    ];
    let mut info = std::mem::MaybeUninit::<libc::kinfo_proc>::zeroed();
    // SAFETY: sysctl receives a bounded writable record and its exact size.
    let result = unsafe {
        libc::sysctl(
            mib.as_ptr(),
            mib.len() as _,
            info.as_mut_ptr().cast(),
            &mut size,
            std::ptr::null_mut(),
            0,
        )
    };
    if result != 0 {
        return Err(io::Error::last_os_error());
    }
    if size != size_of::<libc::kinfo_proc>() {
        return Err(io::ErrorKind::InvalidData.into());
    }
    // SAFETY: KERN_PROC_PID returned a complete C process record.
    let info = unsafe { info.assume_init() };
    Ok(ProcessMemory {
        rss: (info.p_vm_rssize as u64).wrapping_mul(page_size()?),
        vms: (info.p_vm_tsize as u64)
            .wrapping_add(info.p_vm_dsize as u64)
            .wrapping_add(info.p_vm_ssize as u64),
    })
}

#[cfg(windows)]
#[expect(
    unsafe_code,
    reason = "PSAPI provides working set and page file usage on Windows"
)]
pub fn process_memory(pid: u32) -> io::Result<ProcessMemory> {
    use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
    use windows_sys::Win32::System::{
        ProcessStatus::{GetProcessMemoryInfo, PROCESS_MEMORY_COUNTERS},
        Threading::{OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION},
    };

    // SAFETY: OpenProcess consumes a numeric PID and does not access caller memory.
    let raw = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
    if raw.is_null() {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: The successful OpenProcess call transfers a new owned handle.
    let process = unsafe { OwnedHandle::from_raw_handle(raw) };
    let mut counters = PROCESS_MEMORY_COUNTERS::default();
    // SAFETY: The process handle remains valid, and counters is a writable C record.
    let result = unsafe {
        GetProcessMemoryInfo(
            process.as_raw_handle(),
            &mut counters,
            size_of::<PROCESS_MEMORY_COUNTERS>() as u32,
        )
    };
    if result == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(ProcessMemory {
        rss: counters.WorkingSetSize as u64,
        vms: counters.PagefileUsage as u64,
    })
}

#[cfg(not(any(
    target_os = "linux",
    target_os = "android",
    target_os = "freebsd",
    target_os = "macos",
    target_os = "openbsd",
    windows
)))]
pub fn process_memory(_: u32) -> io::Result<ProcessMemory> {
    Err(io::ErrorKind::Unsupported.into())
}
