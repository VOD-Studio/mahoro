//! Wintun interface identity and startup diagnostics.

use std::io;

use ipnet::IpNet;
use md5::{Digest, Md5};

#[cfg(windows)]
pub(super) mod dns;
#[cfg(windows)]
pub(super) mod network;
#[cfg(windows)]
pub(super) mod strict;

pub(super) fn adapter_guid(name: &str) -> u128 {
    // sing-tun reads the digest directly as a Windows GUID. xtun accepts
    // its standard textual byte order, with the first three fields reversed.
    let mut bytes: [u8; 16] = Md5::new()
        .chain_update(b"wintun")
        .chain_update(name.as_bytes())
        .finalize()
        .into();
    bytes[..4].reverse();
    bytes[4..6].reverse();
    bytes[6..8].reverse();
    u128::from_be_bytes(bytes)
}

/// Reopening an adapter must replace stale addresses in the configured
/// families. Only the first address per family replaces old values. Further
/// addresses are aliases on the same adapter.
pub(super) fn configure_addresses(
    addresses: &[IpNet],
    mut replace: impl FnMut(IpNet) -> io::Result<()>,
    mut add: impl FnMut(IpNet) -> io::Result<()>,
) -> io::Result<()> {
    for (ipv4, label) in [(true, "ipv4"), (false, "ipv6")] {
        let family = addresses.iter().filter(|net| net.addr().is_ipv4() == ipv4);
        for (i, address) in family.enumerate() {
            let result = if i == 0 {
                replace(*address)
            } else {
                add(*address)
            };
            result.map_err(|error| {
                io::Error::new(error.kind(), format!("set {label} address: {error}"))
            })?;
        }
    }
    Ok(())
}

pub(super) fn adapter_error(error: io::Error) -> io::Error {
    if let Some(detail) = error.to_string().strip_prefix("loading wintun.dll: ") {
        io::Error::new(
            error.kind(),
            format!("error loading DLL: wintun.dll, {detail}"),
        )
    } else {
        error
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn device_name_selects_the_same_guid_as_sing_tun() {
        assert_eq!(adapter_guid("Meta"), 0x0afd3ed9_02c8_0811_124d_1682118b6574);
        assert_eq!(
            adapter_guid("Fixture42"),
            0xf277ccac_8d34_e6ba_5ad1_d9163ef2124b
        );
        assert_eq!(adapter_guid("界面"), 0xf60c8681_1e17_fc85_e059_0caf9f1e387c);
        assert_ne!(adapter_guid("Meta"), adapter_guid("meta"));
    }

    #[test]
    fn windows_reuse_replaces_only_configured_families_and_keeps_aliases() {
        let first4 = "198.19.253.1/30".parse().unwrap();
        let alias4 = "198.19.253.5/30".parse().unwrap();
        let first6 = "fd00:4321::1/126".parse().unwrap();
        let alias6 = "fd00:4321::5/126".parse().unwrap();
        let mut replaced = Vec::new();
        let mut added = Vec::new();
        configure_addresses(
            &[first6, first4, alias4, alias6],
            |net| {
                replaced.push(net);
                Ok(())
            },
            |net| {
                added.push(net);
                Ok(())
            },
        )
        .unwrap();
        assert_eq!(replaced, [first4, first6]);
        assert_eq!(added, [alias4, alias6]);
        configure_addresses(
            &[first4],
            |net| {
                assert_eq!(net, first4);
                Ok(())
            },
            |_| panic!("no aliases configured"),
        )
        .unwrap();
        let error = configure_addresses(
            &[first6, alias6],
            |_| Ok(()),
            |_| Err(io::Error::new(io::ErrorKind::AddrInUse, "address conflict")),
        )
        .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::AddrInUse);
        assert_eq!(error.to_string(), "set ipv6 address: address conflict");
    }

    #[test]
    fn only_loader_errors_receive_the_wintun_diagnostic() {
        let error = adapter_error(io::Error::new(
            io::ErrorKind::NotFound,
            "loading wintun.dll: module not found",
        ));
        assert_eq!(
            error.to_string(),
            "error loading DLL: wintun.dll, module not found"
        );
        assert_eq!(error.kind(), io::ErrorKind::NotFound);
        assert_eq!(
            adapter_error(io::Error::other("adapter is busy")).to_string(),
            "adapter is busy"
        );
    }
}
