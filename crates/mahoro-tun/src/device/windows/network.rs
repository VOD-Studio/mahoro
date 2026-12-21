//! Wintun adapter configuration, scoped to the LUID of the opened device.

use ipnet::IpNet;
use std::io;
use std::net::IpAddr;
use windows_sys::Win32::Foundation::NO_ERROR;
use windows_sys::Win32::NetworkManagement::IpHelper::{
    GetIpInterfaceEntry, MIB_IPINTERFACE_ROW, SetIpInterfaceEntry,
};
use windows_sys::Win32::NetworkManagement::Ndis::NET_LUID_LH;
use windows_sys::Win32::Networking::WinSock::{
    ADDRESS_FAMILY, AF_INET, AF_INET6, RouterDiscoveryDisabled,
};

use super::dns;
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
        let device = tun.device.as_ref().ok_or(io::ErrorKind::Unsupported)?;
        let index = device.index();
        let luid = NET_LUID_LH {
            Value: device.luid(),
        };
        if self.ipv4 || self.ipv6 {
            dns::configure(&luid, index, self.ipv4, self.ipv6, &self.dns)?;
        }
        let mut installed = tun.install_routes(self.routes)?;
        if self.auto_route {
            installed.dns_cache = Some(dns::ResolverCache::start()?);
        }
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
                index,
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
        row.ForwardingEnabled = 1;
        // SetIpInterfaceEntry rejects an IPv4 site prefix.
        row.SitePrefixLength = 0;
    }
    row.RouterDiscoveryBehavior = RouterDiscoveryDisabled;
    row.DadTransmits = 0;
    row.ManagedAddressConfigurationSupported = 0;
    row.OtherStatefulConfigurationSupported = 0;
    row.NlMtu = mtu;
    if auto_route {
        row.UseAutomaticMetric = 0;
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
                    ManagedAddressConfigurationSupported: 1,
                    OtherStatefulConfigurationSupported: 1,
                    RouterDiscoveryBehavior: 1,
                    Metric: 43,
                    UseAutomaticMetric: 1,
                    ..Default::default()
                };
                update_options(&mut row, 1450, automatic);
                assert_eq!(row.ForwardingEnabled, u8::from(family == AF_INET));
                assert_eq!(row.SitePrefixLength, if family == AF_INET { 0 } else { 32 });
                assert_eq!(row.NlMtu, 1450);
                assert_eq!(row.DadTransmits, 0);
                assert_eq!(row.ManagedAddressConfigurationSupported, 0);
                assert_eq!(row.OtherStatefulConfigurationSupported, 0);
                assert_eq!(row.RouterDiscoveryBehavior, RouterDiscoveryDisabled);
                assert_eq!(row.UseAutomaticMetric, u8::from(!automatic));
                assert_eq!(row.Metric, if automatic { 0 } else { 43 });
            }
        }
    }
}
