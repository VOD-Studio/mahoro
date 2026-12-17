// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

use mahoro_zerotier_iplink::*;
use serde_json::Value;
use std::collections::HashMap;

const NETWORK: u64 = 0x1122334455667788;

#[derive(Default)]
struct Sink(Vec<Frame>);

impl FrameSender for Sink {
    fn send_frame(&mut self, frame: Frame) -> Result<(), String> {
        self.0.push(frame);
        Ok(())
    }
}

fn bytes(s: &Value) -> Vec<u8> {
    let s = s.as_str().unwrap();
    assert!(s.len().is_multiple_of(2));
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

fn frame(input: &Value) -> Frame {
    Frame {
        network_id: input[0].as_u64().unwrap(),
        source: Mac(input[1].as_u64().unwrap()),
        destination: Mac(input[2].as_u64().unwrap()),
        ether_type: input[3].as_u64().unwrap() as u16,
        payload: bytes(&input[4]),
    }
}

#[test]
fn in_memory_peers_match_all_pinned_frames_and_diagnostics() {
    let mut links = HashMap::new();
    let mut count = 0;
    for line in include_str!("frames.jsonl").lines() {
        count += 1;
        let row: Value = serde_json::from_str(line).unwrap();
        let address = row[0].as_u64().unwrap();
        let link = links
            .entry(address)
            .or_insert_with(|| Link::new(NETWORK, address).unwrap());
        let mut sink = Sink::default();
        let input = &row[2];
        let result = match row[1].as_str().unwrap() {
            "config" => {
                let config = LinkConfig {
                    network_id: NETWORK,
                    flags: ENABLE_BROADCAST | ENABLE_NDP_EMULATION,
                    multicast_limit: 8,
                    mtu: 1280,
                    assigned: input
                        .as_array()
                        .unwrap()
                        .iter()
                        .map(|s| s.as_str().unwrap().parse().unwrap())
                        .collect(),
                    routes: vec![],
                };
                link.apply_network_config(&config, &mut sink).map(|()| None)
            }
            "write" => link.write_packet(&bytes(input), &mut sink).map(|()| None),
            "handle" => link.handle_frame(frame(input), &mut sink),
            other => panic!("unexpected step {other}"),
        };
        let expected: Vec<_> = row[5].as_array().unwrap().iter().map(frame).collect();
        assert_eq!(
            result.as_ref().err().map_or("", String::as_str),
            row[3],
            "step {count}"
        );
        assert_eq!(
            result.ok().flatten(),
            (!row[4].is_null()).then(|| bytes(&row[4])),
            "step {count}"
        );
        assert_eq!(sink.0, expected, "step {count}");
    }
    assert_eq!(count, 61);
}
