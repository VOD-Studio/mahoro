//! Session-owned supplemental resolvers for daemon-created macOS utun devices.

use std::ffi::CStr;
use std::io;
use std::net::IpAddr;
use std::process::{Command, Stdio};

use ipnet::IpNet;
use mahoro_net::interfaces::tun_dns_servers;
use system_configuration::core_foundation::array::CFArray;
use system_configuration::core_foundation::base::TCFType;
use system_configuration::core_foundation::dictionary::CFDictionary;
use system_configuration::core_foundation::number::CFNumber;
use system_configuration::core_foundation::string::CFString;
use system_configuration::dynamic_store::{SCDynamicStore, SCDynamicStoreBuilder};
use system_configuration::sys::dynamic_store::SCDynamicStoreAddTemporaryValue;

pub(super) struct AppleDns(Option<SCDynamicStore>);

// SAFETY: the store has no callback, dispatch queue or run-loop binding.
// After registration its sole remaining operation is the final CFRelease.
#[expect(
    unsafe_code,
    reason = "move the callback-free session to the listener's shutdown task"
)]
unsafe impl Send for AppleDns {}

impl AppleDns {
    pub(super) fn apply(
        name: &str,
        fd: i64,
        mode: &str,
        inet4: &[IpNet],
        inet6: &[IpNet],
    ) -> io::Result<Option<Self>> {
        if fd != 0 || matches!(mode, "" | "disabled") {
            return Ok(None);
        }
        let servers = tun_dns_servers(inet4, inet6)?;
        if servers.is_empty() {
            return Ok(None);
        }
        let key = format!("State:/Network/Service/sing-tun-{:032x}/DNS", service_id()?);
        let store = publish(name, &key, &servers)?;
        flush();
        Ok(Some(Self(Some(store))))
    }
}

impl Drop for AppleDns {
    fn drop(&mut self) {
        drop(self.0.take());
        flush();
    }
}

fn flush() {
    let _ = Command::new("/usr/bin/dscacheutil")
        .arg("-flushcache")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status();
}

fn service_id() -> io::Result<u128> {
    let mut id = [0u8; 16];
    getrandom::fill(&mut id).map_err(io::Error::other)?;
    Ok(u128::from_be_bytes(id))
}

fn resolver(servers: &[IpAddr]) -> CFDictionary<CFString, CFArray> {
    let addresses: Vec<_> = servers
        .iter()
        .map(|address| CFString::new(&address.to_string()))
        .collect();
    CFDictionary::from_CFType_pairs(&[
        (
            CFString::new("ServerAddresses"),
            CFArray::from_CFTypes(&addresses).to_untyped(),
        ),
        (
            CFString::new("SupplementalMatchDomains"),
            CFArray::from_CFTypes(&[CFString::new("")]).to_untyped(),
        ),
        (
            CFString::new("SupplementalMatchOrders"),
            CFArray::from_CFTypes(&[CFNumber::from(1_i32)]).to_untyped(),
        ),
    ])
}

#[expect(
    unsafe_code,
    reason = "the SystemConfiguration wrapper only exposes persistent writes"
)]
fn publish(name: &str, key: &str, servers: &[IpAddr]) -> io::Result<SCDynamicStore> {
    let store = SCDynamicStoreBuilder::new(CFString::new(&format!("sing-tun {name}")))
        .build()
        .ok_or_else(|| system_error("SCDynamicStoreCreate"))?;
    let key = CFString::new(key);
    let dictionary = resolver(servers);
    // SAFETY: all three CF objects are retained through this synchronous call.
    // The key is owned by the session and removed by its final release.
    let added = unsafe {
        SCDynamicStoreAddTemporaryValue(
            store.as_concrete_TypeRef(),
            key.as_concrete_TypeRef(),
            dictionary.as_CFTypeRef(),
        )
    };
    if added == 0 {
        return Err(system_error("SCDynamicStoreAddTemporaryValue"));
    }
    Ok(store)
}

#[expect(
    unsafe_code,
    reason = "SystemConfiguration keeps the error on the calling thread"
)]
fn system_error(call: &str) -> io::Error {
    unsafe extern "C" {
        fn SCError() -> i32;
        fn SCErrorString(code: i32) -> *const std::ffi::c_char;
    }
    // SAFETY: SCError and SCErrorString take no pointers. A non-null message
    // is a static NUL-terminated string owned by SystemConfiguration.
    let code = unsafe { SCError() };
    let message = unsafe { SCErrorString(code) };
    if message.is_null() {
        return io::Error::other(format!("{call}: {code}"));
    }
    let message = unsafe { CStr::from_ptr(message) }.to_string_lossy();
    io::Error::other(format!("{call}: {message}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn inherited_devices_disabled_modes_and_host_only_prefixes_do_not_touch_dns() {
        let host = ["198.19.253.1/32".parse().unwrap()];
        for (fd, mode) in [(0, ""), (0, "disabled"), (3, "native"), (3, "hijack")] {
            assert!(
                AppleDns::apply("utun-test", fd, mode, &host, &[])
                    .unwrap()
                    .is_none()
            );
        }
        for mode in ["native", "hijack"] {
            assert!(AppleDns::apply("utun-test", 0, mode, &host, &[]).is_err());
        }
    }

    #[test]
    fn supplemental_dictionary_keeps_the_addresses_and_first_search_order() {
        let addresses = [
            "198.19.253.2".parse().unwrap(),
            "fd00:4321::2".parse().unwrap(),
        ];
        let data = resolver(&addresses);
        assert_eq!(data.len(), 3);
        for (key, expected) in [
            (
                "ServerAddresses",
                CFArray::from_CFTypes(&[
                    CFString::new("198.19.253.2"),
                    CFString::new("fd00:4321::2"),
                ])
                .to_untyped(),
            ),
            (
                "SupplementalMatchDomains",
                CFArray::from_CFTypes(&[CFString::new("")]).to_untyped(),
            ),
            (
                "SupplementalMatchOrders",
                CFArray::from_CFTypes(&[CFNumber::from(1_i32)]).to_untyped(),
            ),
        ] {
            assert_eq!(*data.get(CFString::new(key)), expected);
        }
    }

    #[test]
    #[ignore = "requires root in an isolated macOS test runner"]
    fn temporary_key_disappears_when_the_session_ends() {
        // Never publish a service or resolver in this test. The custom key is
        // outside State:/Network, and the production cache flush is not called.
        use std::time::{Duration, Instant};
        let key = format!("State:/MahoroTests/{:032x}/Fixture", service_id().unwrap());
        let servers = [
            "198.19.253.2".parse().unwrap(),
            "fd00:4321::2".parse().unwrap(),
        ];
        let reader = SCDynamicStoreBuilder::new("Mahoro test reader")
            .build()
            .unwrap();
        assert!(reader.get(key.as_str()).is_none());
        let owner = publish("test", &key, &servers).unwrap();
        let observed = reader
            .get(key.as_str())
            .unwrap()
            .downcast::<CFDictionary>()
            .unwrap();
        assert_eq!(observed, resolver(&servers).to_untyped());
        drop(owner);
        let deadline = Instant::now() + Duration::from_secs(3);
        while reader.get(key.as_str()).is_some() {
            assert!(
                Instant::now() < deadline,
                "temporary test key survived session release"
            );
            std::thread::sleep(Duration::from_millis(10));
        }
    }
}
