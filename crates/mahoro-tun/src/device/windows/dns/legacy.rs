//! Before SetInterfaceDnsSettings, netsh sets the server addresses but
//! leaves the connection-specific search domain on the selected adapter.

use std::io;

use windows_registry::{Key, LOCAL_MACHINE};
use windows_sys::Win32::System::Registry::{KEY_QUERY_VALUE, KEY_SET_VALUE};
use windows_sys::core::GUID;

const SERVICES: &str = r"SYSTEM\CurrentControlSet\Services";

pub(super) fn clear_domain(guid: GUID) -> io::Result<()> {
    clear_domain_in(LOCAL_MACHINE, guid)
}

fn clear_domain_in(root: &Key, guid: GUID) -> io::Result<()> {
    let adapter = root
        .options()
        .access(KEY_QUERY_VALUE)
        .open(adapter_key(guid))
        .map_err(|error| {
            io::Error::other(format!(
                "Error opening adapter-specific TCP/IP network registry key: {error}"
            ))
        })?;
    let paths = adapter.get_multi_string("IpConfig").map_err(|error| {
        io::Error::other(format!("Error reading IpConfig registry key: {error}"))
    })?;
    let interface = interface_key(&paths)?;
    let key = root
        .options()
        .access(KEY_SET_VALUE)
        .open(interface)
        .map_err(|error| {
            io::Error::other(format!(
                "Unable to open TCP/IP network registry key: {error}"
            ))
        })?;
    key.set_string("Domain", "")?;
    Ok(())
}

fn adapter_key(guid: GUID) -> String {
    let low = u64::from_be_bytes(guid.data4);
    format!(
        r"{SERVICES}\Tcpip\Parameters\Adapters\{{{:08X}-{:04X}-{:04X}-{:04X}-{:012X}}}",
        guid.data1,
        guid.data2,
        guid.data3,
        low >> 48,
        low & 0xffff_ffff_ffff,
    )
}

fn interface_key(paths: &[String]) -> io::Result<String> {
    let Some(path) = paths.first().filter(|path| !path.is_empty()) else {
        return Err(io::Error::other("No TCP/IP interfaces found on adapter"));
    };
    Ok(format!(r"{SERVICES}\{path}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn windows_legacy_domain_uses_the_first_ip_config_on_the_selected_adapter() {
        let guid = GUID::from_u128(0x0afd3ed9_02c8_0811_124d_1682118b6574);
        assert_eq!(
            adapter_key(guid),
            r"SYSTEM\CurrentControlSet\Services\Tcpip\Parameters\Adapters\{0AFD3ED9-02C8-0811-124D-1682118B6574}"
        );
        let paths = [
            r"Tcpip\Parameters\Interfaces\{0AFD3ED9-02C8-0811-124D-1682118B6574}".to_owned(),
            r"Tcpip6\Parameters\Interfaces\{0AFD3ED9-02C8-0811-124D-1682118B6574}".to_owned(),
        ];
        assert_eq!(
            interface_key(&paths).unwrap(),
            format!(r"{SERVICES}\{}", paths[0])
        );
        assert_eq!(
            interface_key(&[]).unwrap_err().to_string(),
            "No TCP/IP interfaces found on adapter"
        );
        assert!(interface_key(&[String::new()]).is_err());
    }

    #[test]
    #[ignore = "requires MAHORO_PRIVATE_WINE=1 in a disposable Wine prefix"]
    #[expect(
        unsafe_code,
        reason = "verify the disposable test runtime is Wine before using its private user hive"
    )]
    fn windows_legacy_domain_leaves_other_interfaces_and_values_unchanged() {
        use windows_registry::CURRENT_USER;
        use windows_sys::Win32::System::LibraryLoader::{GetModuleHandleW, GetProcAddress};
        use windows_sys::core::{s, w};

        assert_eq!(std::env::var("MAHORO_PRIVATE_WINE").as_deref(), Ok("1"));
        // SAFETY: ntdll is loaded for the duration of this test. Both names
        // are terminated. Merely checking the export never calls the symbol.
        let ntdll = unsafe { GetModuleHandleW(w!("ntdll.dll")) };
        assert!(!ntdll.is_null());
        assert!(unsafe { GetProcAddress(ntdll, s!("wine_get_version")) }.is_some());

        // Build only a test subtree in a private Wine user hive. The machine
        // registry and real interfaces are never opened in this test.
        let name = format!(r"Software\MahoroLegacyDns-{}", std::process::id());
        assert!(CURRENT_USER.open(&name).is_err());
        let root = CURRENT_USER
            .options()
            .read()
            .write()
            .create()
            .volatile()
            .open(name)
            .unwrap();
        let create = |path: String| {
            root.options()
                .read()
                .write()
                .create()
                .volatile()
                .open(path)
                .unwrap()
        };
        let guid = GUID::from_u128(0x00000002_0000_0000_0000_4e6574446576);
        let paths = [
            r"Tcpip\Parameters\Interfaces\{00000002-0000-0000-0000-4E6574446576}",
            r"Tcpip6\Parameters\Interfaces\{00000002-0000-0000-0000-4E6574446576}",
        ];
        let adapter = create(adapter_key(guid));
        adapter.set_multi_string("IpConfig", &paths).unwrap();
        let [selected, sibling] = paths.map(|path| create(format!(r"{SERVICES}\{path}")));
        for key in [&selected, &sibling] {
            key.set_string("Domain", "fixture.test").unwrap();
            key.set_string("NameServer", "198.19.251.2").unwrap();
        }
        clear_domain_in(&root, guid).unwrap();
        assert_eq!(selected.get_string("Domain").unwrap(), "");
        assert_eq!(sibling.get_string("Domain").unwrap(), "fixture.test");
        assert_eq!(selected.get_string("NameServer").unwrap(), "198.19.251.2");
        assert_eq!(sibling.get_string("NameServer").unwrap(), "198.19.251.2");
        adapter.set_multi_string("IpConfig", &[]).unwrap();
        assert_eq!(
            clear_domain_in(&root, guid).unwrap_err().to_string(),
            "No TCP/IP interfaces found on adapter"
        );
    }
}
