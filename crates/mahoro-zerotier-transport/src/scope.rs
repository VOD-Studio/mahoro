// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

use std::net::IpAddr;

/// Numeric scope used to rank physical paths. A zero scope disallows the
/// address. The node excludes HE tunnelbroker addresses only for path choice.
pub fn path_scope(ip: IpAddr) -> u8 {
    let ip = ip.to_canonical();
    if let IpAddr::V6(addr) = ip
        && addr.octets().starts_with(&[0x20, 0x01, 0x04, 0x70])
    {
        return 0;
    }
    physical_scope(ip)
}

pub(crate) fn physical_scope(ip: IpAddr) -> u8 {
    match ip {
        IpAddr::V4(addr) => match addr.octets() {
            [0 | 127 | 224..=239 | 255, ..] | [169, 254, ..] => 0,
            [
                6 | 11 | 21 | 22 | 25 | 26 | 28..=30 | 51 | 55 | 56 | 240..=254,
                ..,
            ] => 3,
            [10, ..]
            | [100, 64..=127, ..]
            | [172, 16..=31, ..]
            | [192, 168, ..]
            | [192, 0, 2, _]
            | [198, 18..=19, ..]
            | [198, 51, 100, _]
            | [203, 0, 113, _] => 7,
            _ => 4,
        },
        IpAddr::V6(addr) => {
            if addr.is_unspecified()
                || addr.is_loopback()
                || addr.is_multicast()
                || addr.is_unicast_link_local()
            {
                0
            } else if addr.is_unique_local() {
                7
            } else {
                4
            }
        }
    }
}
