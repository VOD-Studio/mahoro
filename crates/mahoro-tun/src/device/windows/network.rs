//! Wintun adapter configuration, scoped to the LUID of the opened device.

use std::io;
use std::net::IpAddr;
use std::os::windows::process::CommandExt;
use std::path::PathBuf;
use std::process::Command;

use ipnet::IpNet;
use windows_sys::Win32::Foundation::NO_ERROR;
use windows_sys::Win32::NetworkManagement::IpHelper::{
    ConvertInterfaceLuidToGuid, DNS_INTERFACE_SETTINGS, DNS_INTERFACE_SETTINGS_VERSION1,
    DNS_SETTING_REGISTRATION_ENABLED, GetIpInterfaceEntry, MIB_IPINTERFACE_ROW,
    SetIpInterfaceEntry,
};
use windows_sys::Win32::NetworkManagement::Ndis::NET_LUID_LH;
use windows_sys::Win32::Networking::WinSock::{
    ADDRESS_FAMILY, AF_INET, AF_INET6, RouterDiscoveryDisabled,
};
use windows_sys::Win32::System::LibraryLoader::{GetModuleHandleW, GetProcAddress};
use windows_sys::Win32::System::SystemInformation::GetSystemDirectoryW;
use windows_sys::core::{GUID, s, w};

use crate::device::{InstalledRoutes, TunDevice};

/// Windows network state for one Wintun listener.
pub struct WindowsNetwork {
    pub mtu: u32,
    pub ipv4: bool,
    pub ipv6: bool,
    pub auto_route: bool,
    pub strict_route: bool,
    pub hijack_dns: bool,
    pub dns: Vec<IpAddr>,
    pub routes: Vec<(IpNet, IpAddr)>,
}

impl WindowsNetwork {
    /// Keep route ownership until the listener shuts down. If any later
    /// option fails the installed routes are removed before closing Wintun.
    pub fn install(self, tun: &TunDevice) -> io::Result<InstalledRoutes> {
        let luid = NET_LUID_LH {
            Value: tun.device.luid(),
        };
        if self.ipv4 || self.ipv6 {
            tun.device.set_dns_servers(&self.dns)?;
            // Like sing-tun, a failure to disable registration is nonfatal.
            disable_registration(&luid, tun.device.index());
        }
        let mut installed = tun.install_routes(self.routes)?;
        for (enabled, family, label) in
            [(self.ipv4, AF_INET, "ipv4"), (self.ipv6, AF_INET6, "ipv6")]
        {
            if enabled {
                configure_family(luid, family, self.mtu, self.auto_route).map_err(|error| {
                    io::Error::new(error.kind(), format!("set {label} options: {error}"))
                })?;
            }
        }
        if self.auto_route && self.strict_route {
            installed.strict = Some(super::strict::StrictRoutes::install(
                tun.device.index(),
                self.ipv4,
                self.ipv6,
                self.hijack_dns,
            )?);
        }
        Ok(installed)
    }
}

fn update_options(row: &mut MIB_IPINTERFACE_ROW, mtu: u32, auto_route: bool) {
    if row.Family == AF_INET {
        row.ForwardingEnabled = true;
        // SetIpInterfaceEntry rejects an IPv4 site prefix.
        row.SitePrefixLength = 0;
    }
    row.RouterDiscoveryBehavior = RouterDiscoveryDisabled;
    row.DadTransmits = 0;
    row.ManagedAddressConfigurationSupported = false;
    row.OtherStatefulConfigurationSupported = false;
    row.NlMtu = mtu;
    if auto_route {
        row.UseAutomaticMetric = false;
        row.Metric = 0;
    }
}

#[expect(
    unsafe_code,
    reason = "IP Helper reads and updates one adapter's IP options"
)]
fn configure_family(
    luid: NET_LUID_LH,
    family: ADDRESS_FAMILY,
    mtu: u32,
    auto_route: bool,
) -> io::Result<()> {
    let mut row = MIB_IPINTERFACE_ROW {
        Family: family,
        InterfaceLuid: luid,
        ..Default::default()
    };
    // SAFETY: the output row is initialized and identifies an open adapter.
    let result = unsafe { GetIpInterfaceEntry(&mut row) };
    if result != NO_ERROR {
        return Err(io::Error::from_raw_os_error(result as i32));
    }
    update_options(&mut row, mtu, auto_route);
    // SAFETY: the row came from IP Helper and retains the same family and LUID.
    let result = unsafe { SetIpInterfaceEntry(&mut row) };
    if result != NO_ERROR {
        return Err(io::Error::from_raw_os_error(result as i32));
    }
    Ok(())
}

#[expect(
    unsafe_code,
    reason = "the DNS registration API is optional on older Windows releases"
)]
fn disable_registration(luid: &NET_LUID_LH, index: u32) {
    type SetDns = unsafe extern "system" fn(GUID, *const DNS_INTERFACE_SETTINGS) -> u32;
    // SAFETY: iphlpapi.dll is a static dependency. The process retains it
    // throughout the call and both function and module names are terminated.
    let module = unsafe { GetModuleHandleW(w!("iphlpapi.dll")) };
    if module.is_null() {
        return;
    }
    // SAFETY: the module is live and the name denotes SetInterfaceDnsSettings.
    let Some(function) = (unsafe { GetProcAddress(module, s!("SetInterfaceDnsSettings")) }) else {
        disable_registration_legacy(index);
        return;
    };
    let mut guid = GUID::default();
    // SAFETY: guid is writable for the conversion of the live adapter's LUID.
    if unsafe { ConvertInterfaceLuidToGuid(luid, &mut guid) } != NO_ERROR {
        return;
    }
    let settings = DNS_INTERFACE_SETTINGS {
        Version: DNS_INTERFACE_SETTINGS_VERSION1,
        Flags: u64::from(DNS_SETTING_REGISTRATION_ENABLED),
        RegistrationEnabled: 0,
        ..Default::default()
    };
    // SAFETY: the resolved function has this ABI. The initialized settings
    // contain no borrowed strings and are valid until the call returns.
    let set =
        unsafe { std::mem::transmute::<unsafe extern "system" fn() -> isize, SetDns>(function) };
    unsafe { set(guid, &settings) };
}

#[expect(
    unsafe_code,
    reason = "resolve the system copy of netsh without searching PATH"
)]
fn disable_registration_legacy(index: u32) {
    let mut buffer = [0u16; 512];
    // SAFETY: the declared capacity is the full length of the output buffer.
    let length = unsafe { GetSystemDirectoryW(buffer.as_mut_ptr(), buffer.len() as u32) } as usize;
    if length == 0 || length >= buffer.len() {
        return;
    }
    let path = PathBuf::from(String::from_utf16_lossy(&buffer[..length])).join("netsh.exe");
    let _ = Command::new(path)
        .creation_flags(0x0800_0000) // CREATE_NO_WINDOW
        .args(["interface", "ipv6", "set", "dnsservers"])
        .arg(format!("name={index}"))
        .arg("register=none")
        .output();
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn windows_options_preserve_manual_metrics_and_apply_zero_only_for_auto_route() {
        for family in [AF_INET, AF_INET6] {
            for automatic in [false, true] {
                let mut row = MIB_IPINTERFACE_ROW {
                    Family: family,
                    SitePrefixLength: 32,
                    DadTransmits: 1,
                    ManagedAddressConfigurationSupported: true,
                    OtherStatefulConfigurationSupported: true,
                    RouterDiscoveryBehavior: 1,
                    Metric: 43,
                    UseAutomaticMetric: true,
                    ..Default::default()
                };
                update_options(&mut row, 1450, automatic);
                assert_eq!(row.ForwardingEnabled, family == AF_INET);
                assert_eq!(row.SitePrefixLength, if family == AF_INET { 0 } else { 32 });
                assert_eq!(row.NlMtu, 1450);
                assert_eq!(row.DadTransmits, 0);
                assert!(!row.ManagedAddressConfigurationSupported);
                assert!(!row.OtherStatefulConfigurationSupported);
                assert_eq!(row.RouterDiscoveryBehavior, RouterDiscoveryDisabled);
                assert_eq!(row.UseAutomaticMetric, !automatic);
                assert_eq!(row.Metric, if automatic { 0 } else { 43 });
            }
        }
    }
}
