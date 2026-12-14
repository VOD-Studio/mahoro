//! IP Helper route notifications and default IPv4 interface selection.

use std::ffi::c_void;
use std::io;
use std::net::Ipv4Addr;
use std::ptr;
use std::sync::LazyLock;

use tokio::sync::watch;
use windows_sys::Win32::Foundation::NO_ERROR;
use windows_sys::Win32::NetworkManagement::IpHelper::{
    CancelMibChangeNotify2, FreeMibTable, GetIfEntry2, GetIpForwardTable2, GetIpInterfaceEntry,
    IF_TYPE_PROP_VIRTUAL, IF_TYPE_SOFTWARE_LOOPBACK, MIB_IF_ROW2, MIB_IPFORWARD_ROW2,
    MIB_IPINTERFACE_ROW, MIB_NOTIFICATION_TYPE, NotifyIpInterfaceChange, NotifyRouteChange2,
};
use windows_sys::Win32::NetworkManagement::Ndis::IfOperStatusUp;
use windows_sys::Win32::Networking::WinSock::{AF_INET, AF_UNSPEC};

use crate::interfaces::{Interface, flush_interface_cache, interfaces};

// No callback borrows a task or a listener. The watch channel coalesces bursts
// and keeps a pending change while a monitor is querying the routing table.
static CHANGES: LazyLock<watch::Sender<()>> = LazyLock::new(|| watch::channel(()).0);

extern "system" fn changed<T>(_: *const c_void, _: *const T, _: MIB_NOTIFICATION_TYPE) {
    CHANGES.send_replace(());
}

pub(super) struct Updates {
    changes: watch::Receiver<()>,
    _routes: Registration,
    _interfaces: Registration,
}

struct Registration(usize);

impl Drop for Registration {
    #[expect(unsafe_code, reason = "IP Helper owns the opaque notification handle")]
    fn drop(&mut self) {
        // SAFETY: the successful registration transferred this handle to us.
        // Drop runs outside the callback, once, after which the handle is unused.
        unsafe { CancelMibChangeNotify2(ptr::with_exposed_provenance_mut(self.0)) };
    }
}

#[expect(
    unsafe_code,
    reason = "IP Helper registers process-wide network callbacks"
)]
pub(super) fn updates() -> io::Result<Updates> {
    let changes = CHANGES.subscribe();
    let mut handle = ptr::null_mut();
    // SAFETY: each callback is static, ignores the context and row pointers,
    // and each call writes one handle that is immediately owned by a guard.
    let routes =
        unsafe { NotifyRouteChange2(AF_UNSPEC, Some(changed), ptr::null(), false, &mut handle) };
    if routes != NO_ERROR {
        return Err(io::Error::from_raw_os_error(routes as i32));
    }
    let routes = Registration(handle.expose_provenance());
    // SAFETY: the output slot may be reused after taking ownership of the first handle.
    let interfaces = unsafe {
        NotifyIpInterfaceChange(AF_UNSPEC, Some(changed), ptr::null(), false, &mut handle)
    };
    if interfaces != NO_ERROR {
        return Err(io::Error::from_raw_os_error(interfaces as i32));
    }
    Ok(Updates {
        changes,
        _routes: routes,
        _interfaces: Registration(handle.expose_provenance()),
    })
}

pub(super) async fn receive(updates: &mut Updates) -> io::Result<()> {
    updates.changes.changed().await.map_err(io::Error::other)
}

pub(super) async fn current_default() -> io::Result<(Option<Interface>, bool)> {
    flush_interface_cache();
    let Some(index) = default_index()? else {
        return Ok((None, false));
    };
    let table = interfaces()?;
    let interface = table
        .entries()
        .iter()
        .find(|interface| interface.index == index)
        .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "interface not found"))?;
    Ok((Some(interface.clone()), false))
}

#[expect(
    unsafe_code,
    reason = "IP Helper returns a variable-length routing table"
)]
fn default_index() -> io::Result<Option<u32>> {
    let mut table = ptr::null_mut();
    // SAFETY: the API initializes one table pointer on success.
    let result = unsafe { GetIpForwardTable2(AF_INET, &mut table) };
    if result != NO_ERROR {
        return Err(io::Error::from_raw_os_error(result as i32));
    }
    // SAFETY: the allocation contains NumEntries rows at Table's aligned
    // offset. Only the selected index survives the release of the table.
    let rows = unsafe {
        std::slice::from_raw_parts(
            ptr::addr_of!((*table).Table).cast::<MIB_IPFORWARD_ROW2>(),
            (*table).NumEntries as usize,
        )
    };
    let index = rows
        .iter()
        .filter_map(route_candidate)
        .min_by_key(|&(metric, _)| metric)
        .map(|(_, index)| index);
    // SAFETY: the table returned by GetIpForwardTable2 is released exactly once.
    unsafe { FreeMibTable(table.cast()) };
    Ok(index)
}

#[expect(unsafe_code, reason = "IP Helper queries interface state by LUID")]
fn route_candidate(row: &MIB_IPFORWARD_ROW2) -> Option<(u32, u32)> {
    if row.DestinationPrefix.PrefixLength != 0 {
        return None;
    }
    // SAFETY: GetIpForwardTable2(AF_INET) only returns IPv4 next hops.
    let gateway = unsafe { row.NextHop.Ipv4.sin_addr.S_un.S_addr };
    if Ipv4Addr::from(gateway.to_ne_bytes()) == Ipv4Addr::new(25, 255, 255, 254) {
        return None; // ZeroTier's synthetic gateway is not an underlay.
    }
    let mut link = MIB_IF_ROW2 {
        InterfaceLuid: row.InterfaceLuid,
        ..Default::default()
    };
    let mut ip = MIB_IPINTERFACE_ROW {
        InterfaceLuid: row.InterfaceLuid,
        Family: AF_INET,
        ..Default::default()
    };
    // SAFETY: both initialized rows are writable for the duration of each call.
    if unsafe { GetIfEntry2(&mut link) } != NO_ERROR
        || unsafe { GetIpInterfaceEntry(&mut ip) } != NO_ERROR
    {
        return None;
    }
    interface_metric(row.Metric, &link, &ip).map(|metric| (metric, link.InterfaceIndex))
}

fn interface_metric(
    route_metric: u32,
    link: &MIB_IF_ROW2,
    ip: &MIB_IPINTERFACE_ROW,
) -> Option<u32> {
    if link.OperStatus != IfOperStatusUp
        || matches!(link.Type, IF_TYPE_PROP_VIRTUAL | IF_TYPE_SOFTWARE_LOOPBACK)
        || !ip.Connected
    {
        return None;
    }
    let metric = route_metric.wrapping_add(ip.Metric);
    (metric < u32::MAX).then_some(metric)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn windows_routes_use_the_connected_underlay_and_combined_metric() {
        let mut link = MIB_IF_ROW2 {
            OperStatus: IfOperStatusUp,
            ..Default::default()
        };
        let mut ip = MIB_IPINTERFACE_ROW {
            Metric: 40,
            Connected: true,
            ..Default::default()
        };
        assert_eq!(interface_metric(3, &link, &ip), Some(43));
        ip.Connected = false;
        assert_eq!(interface_metric(3, &link, &ip), None);
        ip.Connected = true;
        for kind in [IF_TYPE_PROP_VIRTUAL, IF_TYPE_SOFTWARE_LOOPBACK] {
            link.Type = kind;
            assert_eq!(interface_metric(3, &link, &ip), None);
        }
        link.Type = 0;
        link.OperStatus = 0;
        assert_eq!(interface_metric(3, &link, &ip), None);
    }

    #[tokio::test]
    async fn windows_subscriptions_can_be_reopened_without_changing_routes() {
        for _ in 0..2 {
            let mut subscription = updates().unwrap();
            let _ = current_default().await.unwrap();
            changed::<MIB_IPFORWARD_ROW2>(ptr::null(), ptr::null(), 0);
            tokio::time::timeout(
                std::time::Duration::from_secs(2),
                receive(&mut subscription),
            )
            .await
            .unwrap()
            .unwrap();
        }
    }
}
