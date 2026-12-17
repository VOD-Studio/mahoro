// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

#[test]
fn address_scope_for_node_path_selection_matches_go() {
    for line in include_str!("scope.jsonl").lines() {
        let (ip, expected): (std::net::IpAddr, u8) = serde_json::from_str(line).unwrap();
        assert_eq!(mahoro_zerotier_transport::path_scope(ip), expected, "{ip}");
    }
}
