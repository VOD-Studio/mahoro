// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

mod common;
use common::Oracle;
use mahoro_zerotier_bonding::{NO_FLOW_ID, frame_flow_id, packet_flow_id, packet_network_id};
use serde_json::json;

#[test]
fn mobility_and_hop_by_hop_carry_ports_but_fragments_do_not() {
    let mut v6 = [0u8; 52];
    v6[0] = 0x60;
    v6[40] = 17;
    v6[48..].copy_from_slice(&[0x12, 0x34, 0x56, 0x78]);
    for next in [0, 43, 60, 135] {
        v6[6] = next;
        assert_eq!(frame_flow_id(0x86dd, &v6), 0x1234 ^ 0x5678 ^ 17);
    }
    v6[6] = 44;
    assert_eq!(frame_flow_id(0x86dd, &v6), NO_FLOW_ID);
}

fn compare(go: &mut Oracle, ether_type: u16, verb: u8, payload: &[u8]) {
    go.check(
        json!({"Kind":"flow","Verb":verb,"EtherType":ether_type,"Payload":hex::encode(payload)}),
        json!([
            frame_flow_id(ether_type, payload),
            packet_flow_id(verb, payload),
            packet_network_id(verb, payload)
        ]),
    );
}

#[test]
#[ignore = "requires the pinned Go fixture"]
fn typed_frames_network_verbs_and_truncation_boundaries() {
    let mut go = Oracle::new();
    for protocol in 0..=u8::MAX {
        let mut v4 = vec![0; 24];
        v4[0] = 0x45;
        v4[9] = protocol;
        let mut v6 = vec![0; 76];
        v6[0] = 0x60;
        v6[6] = 0;
        v6[40] = 43;
        v6[48] = 60;
        v6[56] = 135;
        v6[64] = protocol;
        for (ty, mut pkt) in [(0x0800u16, v4), (0x86dd, v6)] {
            let offset = pkt.len() - 4;
            pkt[offset..].copy_from_slice(&[0x12, 0x34, 0xab, 0xcd]);
            compare(&mut go, ty, protocol, &pkt);
            for (verb, header) in [(6, 8), (7, 21)] {
                let mut encapsulated = vec![0xf1; header];
                encapsulated.extend(ty.to_be_bytes());
                encapsulated.extend(&pkt);
                compare(&mut go, ty, verb, &encapsulated);
                if protocol == 6 {
                    for len in 0..encapsulated.len() {
                        compare(&mut go, ty, verb, &encapsulated[..len]);
                    }
                    for len in 0..pkt.len() {
                        compare(&mut go, ty, verb, &pkt[..len]);
                    }
                }
            }
            if protocol == 17 {
                for byte in 0..=u8::MAX {
                    pkt[if ty == 0x0800 { 0 } else { 41 }] = byte;
                    compare(&mut go, ty, 6, &pkt);
                }
            }
        }
    }
    go.finish();
}
