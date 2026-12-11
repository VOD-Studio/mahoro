//! Cached system interface lookup with the reference address selection rules.

use std::collections::HashMap;
use std::io;
use std::net::IpAddr;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use getifs::{Flags, InterfaceSnapshot};
use ipnet::IpNet;

#[cfg(target_os = "android")]
mod android;

const CACHE_TTL: Duration = Duration::from_secs(20);
type CachedTable = Result<Arc<InterfaceTable>, Arc<io::Error>>;
static CACHE: Mutex<Option<(Instant, CachedTable)>> = Mutex::new(None);

/// One host interface with its assigned addresses and kernel properties.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Interface {
    pub index: u32,
    pub name: String,
    pub mtu: u32,
    pub flags: Flags,
    pub hardware_addr: Vec<u8>,
    pub addresses: Vec<IpNet>,
}

impl Interface {
    /// Selects the first matching subnet, or the first non-link-local address of the family.
    pub fn pick_address(&self, ipv6: bool, destination: Option<IpAddr>) -> io::Result<IpNet> {
        let mut fallback = None;
        for &prefix in &self.addresses {
            let address = prefix.addr();
            if address.is_ipv6() != ipv6 {
                continue;
            }
            if destination.is_some_and(|destination| prefix.contains(&destination)) {
                return Ok(prefix);
            }
            if fallback.is_none() && !super::is_link_local_unicast(address) {
                if destination.is_none() {
                    return Ok(prefix);
                }
                fallback = Some(prefix);
            }
        }
        fallback.ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "addr not found"))
    }
}

/// An interface snapshot with exact local addresses indexed for loopback checks.
#[derive(Debug)]
pub struct InterfaceTable {
    interfaces: Vec<Interface>,
    local: HashMap<IpAddr, usize>,
}

impl InterfaceTable {
    fn capture() -> io::Result<Self> {
        #[cfg(target_os = "android")]
        let interfaces = if android::force_requested() {
            android::interfaces()?
        } else {
            native_interfaces().or_else(|_| android::interfaces())?
        };
        #[cfg(not(target_os = "android"))]
        let interfaces = native_interfaces()?;
        let mut local = HashMap::new();
        for (position, interface) in interfaces.iter().enumerate() {
            if interface.flags.contains(Flags::UP) {
                for prefix in &interface.addresses {
                    local.insert(prefix.addr(), position);
                }
            }
        }
        Ok(Self { interfaces, local })
    }

    /// Lists all interfaces, including interfaces that are down or have no IP address.
    pub fn entries(&self) -> &[Interface] {
        &self.interfaces
    }

    /// Finds an interface by its exact system name.
    pub fn by_name(&self, name: &str) -> io::Result<&Interface> {
        self.interfaces
            .iter()
            .find(|interface| interface.name == name)
            .ok_or_else(interface_not_found)
    }

    /// Prefers an exact assigned address before looking up the longest matching prefix.
    pub fn by_address(&self, address: IpAddr) -> io::Result<&Interface> {
        if let Some(&position) = self.local.get(&address) {
            return Ok(&self.interfaces[position]);
        }
        self.interfaces
            .iter()
            .filter(|interface| interface.flags.contains(Flags::UP))
            .flat_map(|interface| {
                interface
                    .addresses
                    .iter()
                    .map(move |prefix| (interface, prefix))
            })
            .filter(|(_, prefix)| prefix.contains(&address))
            .max_by_key(|(_, prefix)| prefix.prefix_len())
            .map(|(interface, _)| interface)
            .ok_or_else(interface_not_found)
    }

    /// Reports whether an up interface has this exact address.
    pub fn is_local_ip(&self, address: IpAddr) -> bool {
        self.local.contains_key(&address)
    }
}

fn native_interfaces() -> io::Result<Vec<Interface>> {
    let system = InterfaceSnapshot::capture()?;
    Ok(system
        .interfaces()
        .iter()
        .map(|interface| Interface {
            index: interface.index(),
            name: interface.name().to_string(),
            mtu: interface.mtu(),
            flags: interface.flags(),
            hardware_addr: interface
                .hardware_addr()
                .map_or_else(Vec::new, |address| address.as_bytes().to_vec()),
            addresses: system
                .networks()
                .iter()
                .filter(|prefix| prefix.index() == interface.index())
                .map(|prefix| prefix.net())
                .collect(),
        })
        .collect())
}

fn interface_not_found() -> io::Error {
    io::Error::new(io::ErrorKind::NotFound, "interface not found")
}

/// Reads interface properties, reusing the 20-second system snapshot.
pub fn interfaces() -> io::Result<Arc<InterfaceTable>> {
    let mut cache = CACHE.lock().unwrap_or_else(PoisonError::into_inner);
    if cache
        .as_ref()
        .is_some_and(|(created, _)| created.elapsed() >= CACHE_TTL)
    {
        *cache = None;
    }
    let (_, result) = cache.get_or_insert_with(|| {
        let started = Instant::now();
        let result = InterfaceTable::capture().map(Arc::new).map_err(Arc::new);
        (started, result)
    });
    result
        .clone()
        .map_err(|error| io::Error::new(error.kind(), error))
}

/// Forces the next query to capture a fresh interface snapshot.
pub fn flush_interface_cache() {
    *CACHE.lock().unwrap_or_else(PoisonError::into_inner) = None;
}
