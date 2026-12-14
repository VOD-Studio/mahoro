//! TUN outbound interface selection and route/link monitoring.

#[cfg(any(target_os = "linux", target_os = "android"))]
#[path = "auto_detect/netlink.rs"]
mod platform;
#[cfg(any(target_os = "macos", target_os = "ios"))]
#[path = "auto_detect/darwin.rs"]
mod platform;
#[cfg(windows)]
#[path = "auto_detect/windows.rs"]
mod platform;
#[cfg(target_os = "android")]
pub use platform::override_android_vpn;

use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::Arc;
use std::time::Duration;

use arc_swap::ArcSwapOption;
use tokio::task::JoinHandle;

use super::{Interface, interfaces};

const UPDATE_DELAY: Duration = Duration::from_secs(1);
const INVALID: &str = "<invalid>";
static ACTIVE: ArcSwapOption<Finder> = ArcSwapOption::const_empty();

struct Finder {
    tun_name: String,
    default: ArcSwapOption<Interface>,
    #[cfg(target_os = "android")]
    vpn: tokio::sync::watch::Sender<bool>,
}

/// Watches the default interface and optionally installs the outbound TUN finder.
pub struct InterfaceMonitor {
    finder: Arc<Finder>,
    task: Option<JoinHandle<()>>,
}

impl InterfaceMonitor {
    /// Returns whether a TUN currently selects the interface for outbound sockets.
    #[must_use]
    pub fn outbound_selection_active() -> bool {
        ACTIVE.load().is_some()
    }

    pub async fn start(
        tun_name: String,
        bind_outbound: bool,
        on_change: impl Fn(Option<&str>) + Send + Sync + 'static,
    ) -> io::Result<Self> {
        let mut updates = platform::updates()?;
        let finder = Arc::new(Finder {
            tun_name,
            default: ArcSwapOption::const_empty(),
            #[cfg(target_os = "android")]
            vpn: tokio::sync::watch::Sender::new(false),
        });
        if bind_outbound
            && ACTIVE
                .compare_and_swap(&None::<Arc<Finder>>, Some(finder.clone()))
                .is_some()
        {
            return Err(io::Error::new(
                io::ErrorKind::AlreadyExists,
                "not allowed two tun listener using auto-detect-interface",
            ));
        }

        // Own the registration before awaiting the first dump so cancellation releases it too.
        let mut monitor = Self {
            finder: finder.clone(),
            task: None,
        };
        let mut initialized = false;
        let mut retry = refresh(&finder, &mut initialized, &on_change).await;
        monitor.task = Some(tokio::spawn(async move {
            loop {
                if !retry
                    && let Err(error) = platform::receive(&mut updates).await
                    && !events_lost(&error)
                {
                    tracing::warn!(%error, "reading TUN route and link updates");
                }
                tokio::time::sleep(UPDATE_DELAY).await;
                retry = refresh(&finder, &mut initialized, &on_change).await;
            }
        }));
        Ok(monitor)
    }

    /// Android reports whether a separate system VPN owns any UID ranges.
    #[cfg(target_os = "android")]
    pub fn android_vpn(&self) -> tokio::sync::watch::Receiver<bool> {
        self.finder.vpn.subscribe()
    }

    pub async fn close(mut self) {
        if let Some(task) = self.task.take() {
            task.abort();
            let _ = task.await;
        }
    }
}

#[cfg(unix)]
fn events_lost(error: &io::Error) -> bool {
    error.raw_os_error() == Some(libc::ENOBUFS)
}

#[cfg(windows)]
fn events_lost(_: &io::Error) -> bool {
    false
}

impl Drop for InterfaceMonitor {
    fn drop(&mut self) {
        if let Some(task) = &self.task {
            task.abort();
        }
        ACTIVE.compare_and_swap(&self.finder, None);
    }
}

/// Selects an interface for the destination when the TUN finder is active.
pub(crate) fn find_interface(destination: Option<IpAddr>) -> Option<String> {
    let finder = ACTIVE.load();
    let finder = finder.as_ref()?;
    let table = interfaces().ok();
    let default = finder.default.load();
    [
        destination.map(|address| address.to_canonical()),
        Some(Ipv4Addr::UNSPECIFIED.into()),
        Some(Ipv6Addr::UNSPECIFIED.into()),
    ]
    .into_iter()
    .filter_map(|address| {
        address
            .and_then(|address| table.as_ref()?.by_address(address).ok())
            .or(default.as_deref())
            .map(|interface| interface.name.as_str())
    })
    .find(|name| !name.is_empty() && *name != "<nil>" && *name != finder.tun_name)
    .or(Some(INVALID))
    .map(str::to_owned)
}

async fn refresh(
    finder: &Finder,
    initialized: &mut bool,
    on_change: &impl Fn(Option<&str>),
) -> bool {
    match platform::current_default().await {
        Ok((interface, vpn)) => {
            #[cfg(target_os = "android")]
            let vpn_changed = finder.vpn.send_if_modified(|previous| {
                let changed = *previous != vpn;
                *previous = vpn;
                changed
            });
            #[cfg(not(target_os = "android"))]
            let vpn_changed = vpn;
            let interface = interface.map(Arc::new);
            let old = finder.default.swap(interface.clone());
            if !*initialized || old != interface || vpn_changed {
                on_change(interface.as_ref().map(|interface| interface.name.as_str()));
            }
            *initialized = true;
            false
        }
        Err(error) => {
            tracing::warn!(%error, "checking the TUN default interface");
            true
        }
    }
}
