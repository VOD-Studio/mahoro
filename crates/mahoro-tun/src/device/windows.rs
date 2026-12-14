//! Wintun interface identity and startup diagnostics.

use std::io;

use md5::{Digest, Md5};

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
