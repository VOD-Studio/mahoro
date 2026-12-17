// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

use std::net::IpAddr;

use mahoro_zerotier_iplink::{
    Mac, address_from_rfc4193, address_from_six_plane, rfc4193_address, six_plane_address,
};
use serde_json::Value;

#[test]
fn addresses_match_pinned_zerotier() {
    let lines = include_str!("addresses.jsonl").lines();
    assert_eq!(lines.clone().count(), 36);
    for line in lines {
        let row: Value = serde_json::from_str(line).unwrap();
        let nid = row[0].as_u64().unwrap();
        let node = row[1].as_u64().unwrap();
        let mac = Mac::for_address(node, nid);
        assert_eq!(mac.to_string(), row[2]);
        let hex: String = mac
            .bytes()
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect();
        assert_eq!(hex, row[3]);
        assert_eq!(mac.as_u64(), row[4]);
        assert_eq!(mac.address(nid), row[5]);
        let rfc = rfc4193_address(nid, node);
        assert_eq!(rfc.to_string(), row[6]);
        assert_eq!(
            address_from_rfc4193(nid, rfc.addr()),
            row[8].as_bool().unwrap().then(|| row[7].as_u64().unwrap())
        );
        let plane = six_plane_address(nid, node);
        assert_eq!(plane.to_string(), row[9]);
        assert_eq!(
            address_from_six_plane(nid, plane.addr()),
            row[11]
                .as_bool()
                .unwrap()
                .then(|| row[10].as_u64().unwrap())
        );
        assert_eq!(address_from_rfc4193(nid ^ 1, rfc.addr()), None);
        assert_eq!(address_from_six_plane(nid ^ 1, plane.addr()), None);
        assert_eq!(Mac::from_bytes(&mac.bytes()), Ok(mac));
        assert!(!mac.is_multicast() && !mac.is_broadcast());
    }
}

#[test]
fn frame_prefix_and_special_mac_addresses() {
    let raw = [0xff; 7];
    for len in 0..6 {
        assert_eq!(
            Mac::from_bytes(&raw[..len]).unwrap_err(),
            "invalid Ethernet MAC"
        );
    }
    let broadcast = Mac::from_bytes(&raw).unwrap();
    assert_eq!(broadcast, Mac::new(u64::MAX));
    assert!(broadcast.is_broadcast() && broadcast.is_multicast());
    let group = Mac::new(0x3333_0000_0001);
    assert!(!group.is_broadcast() && group.is_multicast());
}

#[test]
fn six_plane_routes_the_whole_node_prefix() {
    let nid = 0x1122_3344_5566_7788;
    let IpAddr::V6(host) = six_plane_address(nid, 7).addr() else {
        unreachable!()
    };
    let subnet = IpAddr::from((host.to_bits() | 0xffff_ffff_ffff).to_be_bytes());
    assert_eq!(address_from_six_plane(nid, subnet), Some(7));
    for ip in ["127.0.0.1", "::1", "::ffff:192.0.2.4"] {
        let ip = ip.parse().unwrap();
        assert_eq!(address_from_rfc4193(nid, ip), None);
        assert_eq!(address_from_six_plane(nid, ip), None);
    }
}
