// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

use std::collections::BTreeSet;
use std::time::Duration;

use super::*;
use crate::LinkConfig;
use serde_json::Value;

const NID: u64 = 0x1122334455667788;
const NODE: u64 = 0x0102030405;

#[derive(Default)]
struct Sink {
    active: BTreeSet<u64>,
    frames: Vec<Frame>,
    fail: Option<Mac>,
}

impl FrameSender for Sink {
    fn send_frame(&mut self, frame: Frame) -> Result<(), String> {
        self.frames.push(frame);
        Ok(())
    }
    fn subscribe_multicast(&mut self, nid: u64, group: MulticastGroup) -> Result<(), String> {
        assert_eq!(nid, NID);
        assert_eq!(group.adi, 0);
        if self.fail == Some(group.mac) {
            return Err("transient subscription failure".into());
        }
        self.active.insert(group.mac.as_u64());
        Ok(())
    }
    fn unsubscribe_multicast(&mut self, nid: u64, group: MulticastGroup) -> Result<(), String> {
        assert_eq!(nid, NID);
        self.active.remove(&group.mac.as_u64());
        Ok(())
    }
}

fn setup() -> (Link, LinkConfig, Sink) {
    let mut link = Link::new(NID, NODE).unwrap();
    let mut sink = Sink::default();
    let config = LinkConfig {
        network_id: NID,
        mtu: 1600,
        multicast_limit: 32,
        assigned: vec![
            "192.0.2.10/24".parse().unwrap(),
            "fe80::10/64".parse().unwrap(),
        ],
        ..Default::default()
    };
    link.apply_network_config(&config, &mut sink).unwrap();
    (link, config, sink)
}

fn payload(row: &Value) -> Vec<u8> {
    let hex = row[1].as_str().unwrap();
    (0..hex.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
        .collect()
}

fn steps() -> impl Iterator<Item = Value> {
    include_str!("../../tests/membership.jsonl")
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
}

#[test]
fn igmp_and_mld_match_the_pinned_membership_trace() {
    let (mut link, mut config, mut sink) = setup();
    let mut now = Instant::now();
    let mut count = 0;
    for row in steps() {
        count += 1;
        let data = payload(&row);
        let input = row[2].as_u64().unwrap();
        sink.frames.clear();
        let result = match row[0].as_str().unwrap() {
            "write" => link.write_at(&data, now, &mut sink).map(|()| None),
            "receive" => {
                let kind = if data[0] >> 4 == 6 {
                    ETHERTYPE_IPV6
                } else {
                    ETHERTYPE_IPV4
                };
                let frame = Frame {
                    network_id: NID,
                    source: Mac(0),
                    destination: Mac(0),
                    ether_type: kind,
                    payload: data.clone(),
                };
                link.handle_at(frame, now, &mut sink)
            }
            "wait" => {
                now += Duration::from_millis(input);
                link.process_background_tasks(now, &mut sink).map(|()| None)
            }
            "limit" | "mtu" => {
                if row[0] == "limit" {
                    config.multicast_limit = input as u32;
                } else {
                    config.mtu = input as u32;
                }
                link.apply_network_config(&config, &mut sink).map(|()| None)
            }
            other => panic!("unexpected action {other}"),
        };
        assert_eq!(
            result.as_ref().err().map_or("", String::as_str),
            row[3],
            "step {count}"
        );
        assert_eq!(sink.frames.len(), row[4], "step {count}");
        assert_eq!(
            result.ok().flatten(),
            row[5].as_bool().unwrap().then_some(data),
            "step {count}"
        );
        assert_eq!(serde_json::json!(sink.active), row[6], "step {count}");
    }
    assert_eq!(count, 69);
}

#[test]
fn retry_failed_reports_and_restore_subscriptions_on_interface_rollback() {
    let (mut link, mut config, mut sink) = setup();
    let join = payload(&steps().next().unwrap());
    let group = Mac(0x0100_5e0a_0b0c);
    sink.fail = Some(group);
    link.write_packet(&join, &mut sink).unwrap();
    assert!(!sink.active.contains(&group.as_u64()));
    sink.fail = None;
    link.process_background_tasks(Instant::now(), &mut sink)
        .unwrap();
    assert!(sink.active.contains(&group.as_u64()));
    let old = sink.active.clone();
    // Reordering should not invalidate the interface or its learned state.
    config.assigned.reverse();
    link.apply_network_config(&config, &mut sink).unwrap();
    assert_eq!(sink.active, old);
    sink.fail = Some(Mac(0x3333_ff00_0099));
    config.assigned = vec!["fe80::99/64".parse().unwrap()];
    assert_eq!(
        link.apply_network_config(&config, &mut sink).unwrap_err(),
        "transient subscription failure"
    );
    assert_eq!(sink.active, old);
    assert_eq!(link.config().unwrap().assigned.len(), 2);
    sink.fail = None;
    link.apply_network_config(&config, &mut sink).unwrap();
    assert!(!sink.active.contains(&group.as_u64()));
}

#[test]
fn truncated_control_frames_never_create_membership_or_panic() {
    let (mut link, _, mut sink) = setup();
    let initial = sink.active.clone();
    for row in steps() {
        let packet = payload(&row);
        if packet.is_empty() {
            continue;
        }
        let kind = if packet[0] >> 4 == 6 {
            ETHERTYPE_IPV6
        } else {
            ETHERTYPE_IPV4
        };
        // Removing only Ethernet padding still leaves a complete IP packet.
        let length = if kind == ETHERTYPE_IPV6 {
            40 + usize::from(u16_at(&packet, 4))
        } else {
            usize::from(u16_at(&packet, 2))
        };
        for end in 0..length.min(packet.len()) {
            let short = &packet[..end];
            assert!(link.write_packet(short, &mut sink).is_err());
            let frame = link.frame(Mac(0), kind, short.to_vec());
            link.handle_frame(frame, &mut sink).unwrap();
        }
    }
    assert_eq!(sink.active, initial);
}
