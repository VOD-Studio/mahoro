//! Windows DNS registration is per adapter and per configured address family.
//! In particular a single-stack listener must leave the other family alone.

mod legacy;

use std::io;
use std::net::IpAddr;
use std::os::windows::process::CommandExt;
use std::path::PathBuf;
use std::process::Command;

use windows_sys::Win32::Foundation::{ERROR_PROC_NOT_FOUND, FreeLibrary, NO_ERROR};
use windows_sys::Win32::NetworkManagement::IpHelper::{
    ConvertInterfaceLuidToGuid, DNS_INTERFACE_SETTINGS, DNS_INTERFACE_SETTINGS_VERSION1,
    DNS_SETTING_IPV6, DNS_SETTING_NAMESERVER, DNS_SETTING_REGISTRATION_ENABLED,
    DNS_SETTING_SEARCHLIST,
};
use windows_sys::Win32::NetworkManagement::Ndis::NET_LUID_LH;
use windows_sys::Win32::System::LibraryLoader::{
    GetModuleHandleW, GetProcAddress, LOAD_LIBRARY_SEARCH_SYSTEM32, LoadLibraryExW,
};
use windows_sys::Win32::System::SystemInformation::GetSystemDirectoryW;
use windows_sys::core::{GUID, s, w};

type SetDns = unsafe extern "system" fn(GUID, *const DNS_INTERFACE_SETTINGS) -> u32;

pub(super) fn configure(
    luid: &NET_LUID_LH,
    index: u32,
    ipv4: bool,
    ipv6: bool,
    servers: &[IpAddr],
) -> io::Result<()> {
    let guid = adapter_guid(luid)?;
    let set = dns_function();
    for_families(ipv4, ipv6, servers, |v6, addresses| {
        let mut names = addresses
            .join(",")
            .encode_utf16()
            .chain([0])
            .collect::<Vec<_>>();
        let mut empty = [0u16];
        let settings = settings(v6, &mut names, &mut empty);
        if !apply(set, guid, &settings)? {
            let family = if v6 { "ipv6" } else { "ipv4" };
            netsh(
                index,
                family,
                "set",
                &["source=static", "address=none", "validate=no"],
            )?;
            for address in addresses {
                netsh(
                    index,
                    family,
                    "add",
                    &[&format!("address={address}"), "validate=no"],
                )?;
            }
            legacy::clear_domain(guid)?;
        }
        Ok(())
    })?;

    // Registration is shared by both IP families and is best effort in sing-tun.
    let registration = DNS_INTERFACE_SETTINGS {
        Version: DNS_INTERFACE_SETTINGS_VERSION1,
        Flags: u64::from(DNS_SETTING_REGISTRATION_ENABLED),
        RegistrationEnabled: 0,
        ..Default::default()
    };
    if let Ok(false) = apply(set, guid, &registration) {
        let _ = netsh(index, "ipv6", "set", &["register=none"]);
    }
    Ok(())
}

fn for_families(
    ipv4: bool,
    ipv6: bool,
    servers: &[IpAddr],
    mut write: impl FnMut(bool, &[String]) -> io::Result<()>,
) -> io::Result<()> {
    for (enabled, v6, label) in [(ipv4, false, "ipv4"), (ipv6, true, "ipv6")] {
        if enabled {
            let addresses: Vec<_> = servers
                .iter()
                .filter(|address| address.is_ipv6() == v6)
                .map(ToString::to_string)
                .collect();
            write(v6, &addresses).map_err(|error| {
                io::Error::new(error.kind(), format!("set {label} dns: {error}"))
            })?;
        }
    }
    Ok(())
}

fn settings(v6: bool, names: &mut [u16], search: &mut [u16; 1]) -> DNS_INTERFACE_SETTINGS {
    let flags =
        DNS_SETTING_NAMESERVER | DNS_SETTING_SEARCHLIST | if v6 { DNS_SETTING_IPV6 } else { 0 };
    DNS_INTERFACE_SETTINGS {
        Version: DNS_INTERFACE_SETTINGS_VERSION1,
        Flags: u64::from(flags),
        NameServer: names.as_mut_ptr(),
        SearchList: search.as_mut_ptr(),
        ..Default::default()
    }
}

#[expect(
    unsafe_code,
    reason = "convert the active interface LUID with IP Helper"
)]
fn adapter_guid(luid: &NET_LUID_LH) -> io::Result<GUID> {
    let mut guid = GUID::default();
    // SAFETY: the LUID belongs to the open adapter and guid is writable.
    let status = unsafe { ConvertInterfaceLuidToGuid(luid, &mut guid) };
    if status != NO_ERROR {
        return Err(io::Error::from_raw_os_error(status as i32));
    }
    Ok(guid)
}

#[expect(
    unsafe_code,
    reason = "the DNS API is optional on older Windows releases"
)]
fn dns_function() -> Option<SetDns> {
    // SAFETY: iphlpapi.dll is a static dependency. The process retains it
    // throughout the call and both function and module names are terminated.
    let module = unsafe { GetModuleHandleW(w!("iphlpapi.dll")) };
    if module.is_null() {
        return None;
    }
    // SAFETY: the module is live and the name denotes SetInterfaceDnsSettings.
    let function = unsafe { GetProcAddress(module, s!("SetInterfaceDnsSettings")) }?;
    // SAFETY: the resolved IP Helper function has this ABI.
    Some(unsafe { std::mem::transmute::<unsafe extern "system" fn() -> isize, SetDns>(function) })
}

/// False selects the legacy per-family netsh operation.
#[expect(unsafe_code, reason = "call the dynamically resolved IP Helper API")]
fn apply(set: Option<SetDns>, guid: GUID, settings: &DNS_INTERFACE_SETTINGS) -> io::Result<bool> {
    let Some(set) = set else { return Ok(false) };
    // SAFETY: the initialized settings and any UTF-16 strings they reference
    // are held by configure until the synchronous call returns.
    match unsafe { set(guid, settings) } {
        NO_ERROR => Ok(true),
        ERROR_PROC_NOT_FOUND => Ok(false),
        status => Err(io::Error::from_raw_os_error(status as i32)),
    }
}

#[expect(
    unsafe_code,
    reason = "resolve the system copy of netsh without searching PATH"
)]
fn netsh(index: u32, family: &str, operation: &str, args: &[&str]) -> io::Result<()> {
    let mut buffer = [0u16; 512];
    // SAFETY: the declared capacity is the full length of the output buffer.
    let length = unsafe { GetSystemDirectoryW(buffer.as_mut_ptr(), buffer.len() as u32) } as usize;
    if length == 0 || length >= buffer.len() {
        return Err(io::Error::last_os_error());
    }
    let path = PathBuf::from(String::from_utf16_lossy(&buffer[..length])).join("netsh.exe");
    let output = Command::new(path)
        .creation_flags(0x0800_0000) // CREATE_NO_WINDOW
        .args(["interface", family, operation, "dnsservers"])
        .arg(format!("name={index}"))
        .args(args)
        .output()?;
    if !output.status.success() {
        return Err(io::Error::other(format!(
            "netsh: {}",
            String::from_utf8_lossy(&output.stdout).trim()
        )));
    }
    Ok(())
}

/// Flush when automatic routes become live, and again after their owner closes.
pub(crate) struct ResolverCache(fn() -> io::Result<()>);

impl ResolverCache {
    pub(super) fn start() -> io::Result<Self> {
        Self::register(flush)
    }

    fn register(reset: fn() -> io::Result<()>) -> io::Result<Self> {
        reset()?;
        Ok(Self(reset))
    }
}

impl Drop for ResolverCache {
    fn drop(&mut self) {
        let _ = (self.0)();
    }
}

#[expect(
    unsafe_code,
    reason = "DnsFlushResolverCache is absent from windows-sys"
)]
fn flush() -> io::Result<()> {
    // SAFETY: resolve the fixed system DLL using only the system directory.
    let module = unsafe {
        LoadLibraryExW(
            w!("dnsapi.dll"),
            std::ptr::null_mut(),
            LOAD_LIBRARY_SEARCH_SYSTEM32,
        )
    };
    if module.is_null() {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: the library is held until after the synchronous call.
    let result = match unsafe { GetProcAddress(module, s!("DnsFlushResolverCache")) } {
        Some(function) => {
            // SAFETY: DnsFlushResolverCache takes no arguments and returns a BOOL.
            let reset = unsafe {
                std::mem::transmute::<
                    unsafe extern "system" fn() -> isize,
                    unsafe extern "system" fn() -> i32,
                >(function)
            };
            if unsafe { reset() } == 0 {
                Err(io::Error::last_os_error())
            } else {
                Ok(())
            }
        }
        None => Err(io::Error::last_os_error()),
    };
    // SAFETY: consume the single reference acquired above.
    unsafe { FreeLibrary(module) };
    result
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    #[test]
    fn windows_dns_updates_only_configured_families_and_clears_disabled_servers() {
        let servers = [
            "fd00:4321::2".parse().unwrap(),
            "198.19.253.2".parse().unwrap(),
            "fd00:4321::3".parse().unwrap(),
        ];
        for (v4, v6) in [(true, false), (false, true), (true, true), (false, false)] {
            for enabled in [true, false] {
                let mut writes = Vec::new();
                for_families(
                    v4,
                    v6,
                    if enabled { &servers } else { &[] },
                    |is_v6, values| {
                        writes.push((is_v6, values.join(",")));
                        Ok(())
                    },
                )
                .unwrap();
                let mut expected = Vec::new();
                if v4 {
                    expected.push((false, if enabled { "198.19.253.2" } else { "" }.to_owned()));
                }
                if v6 {
                    expected.push((
                        true,
                        if enabled {
                            "fd00:4321::2,fd00:4321::3"
                        } else {
                            ""
                        }
                        .to_owned(),
                    ));
                }
                assert_eq!(writes, expected);
            }
        }
        let error = for_families(true, true, &servers, |v6, _| {
            assert!(!v6);
            Err(io::Error::other("busy"))
        })
        .unwrap_err();
        assert_eq!(error.to_string(), "set ipv4 dns: busy");
    }

    #[test]
    fn windows_dns_settings_clear_search_list_and_select_the_correct_family() {
        for v6 in [false, true] {
            let mut empty = [0u16];
            let mut names = [0u16];
            let config = settings(v6, &mut names, &mut empty);
            assert_eq!(config.Version, 1);
            assert_eq!(config.Flags, if v6 { 7 } else { 6 });
            assert_eq!(config.NameServer, names.as_mut_ptr());
            assert_eq!(config.SearchList, empty.as_mut_ptr());
            assert!(!apply(None, GUID::default(), &config).unwrap());
        }
    }

    #[test]
    fn windows_resolver_cache_brackets_the_route_lifetime() {
        static CALLS: AtomicUsize = AtomicUsize::new(0);
        let guard = ResolverCache::register(|| {
            CALLS.fetch_add(1, Ordering::Relaxed);
            Ok(())
        })
        .unwrap();
        assert_eq!(CALLS.load(Ordering::Relaxed), 1);
        drop(guard);
        assert_eq!(CALLS.load(Ordering::Relaxed), 2);
        assert!(
            ResolverCache::register(|| {
                CALLS.fetch_add(1, Ordering::Relaxed);
                Err(io::Error::other("unavailable"))
            })
            .is_err()
        );
        assert_eq!(CALLS.load(Ordering::Relaxed), 3);
    }
}
