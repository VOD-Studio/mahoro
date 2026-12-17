// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

use crate::Result;

pub const MASK: u64 = 0xff_ffff_ffff;

pub fn is_reserved(address: u64) -> bool {
    address & MASK == 0 || address & 0xff_0000_0000 == 0xff_0000_0000
}

pub fn is_ad_hoc(network: u64) -> bool {
    network >> 56 == 0xff
}

pub fn controller(network: u64) -> u64 {
    network >> 24
}

pub fn address_bytes(address: u64) -> [u8; 5] {
    address.to_be_bytes()[3..].try_into().unwrap()
}

pub(crate) fn from_bytes(bytes: [u8; 5]) -> u64 {
    let mut raw = [0; 8];
    raw[3..].copy_from_slice(&bytes);
    u64::from_be_bytes(raw)
}

pub fn parse_address(input: &str) -> Result<u64> {
    parse_hex(input, 10, "address").and_then(|value| {
        if is_reserved(value) {
            Err("invalid ZeroTier address".to_owned())
        } else {
            Ok(value)
        }
    })
}

pub fn parse_network_id(input: &str) -> Result<u64> {
    parse_hex(input, 16, "network ID").and_then(|value| {
        if !is_ad_hoc(value) && is_reserved(controller(value)) {
            Err("invalid ZeroTier network ID".to_owned())
        } else {
            Ok(value)
        }
    })
}

fn parse_hex(input: &str, length: usize, name: &str) -> Result<u64> {
    if input.len() != length {
        return Err(format!("invalid ZeroTier {name}"));
    }
    if let Some(&byte) = input
        .as_bytes()
        .iter()
        .find(|byte| !byte.is_ascii_hexdigit())
    {
        let shown = if byte.is_ascii_graphic() || byte == b' ' {
            format!(" '{}'", char::from(byte))
        } else {
            String::new()
        };
        return Err(format!(
            "invalid ZeroTier {name}: encoding/hex: invalid byte: U+{byte:04X}{shown}"
        ));
    }
    u64::from_str_radix(input, 16).map_err(|_| format!("invalid ZeroTier {name}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reserved_addresses_are_allowed_only_for_ad_hoc_networks() {
        assert!(parse_address("0000000000").is_err());
        assert!(parse_address("ff00000001").is_err());
        assert!(parse_network_id("0000000000000001").is_err());
        assert!(parse_network_id("ff00000000000001").is_ok());
        assert_eq!(parse_address("000000A1a2").unwrap(), 0xa1a2);
        assert_eq!(
            parse_network_id("abcd000000123456").map(controller),
            Ok(0xabcd000000)
        );
    }
}
