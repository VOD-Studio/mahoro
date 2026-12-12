use std::{collections::BTreeMap, env, process::Command};

use kcptun_rs::fec::{Packet, Sender, Shard};
use serde::Deserialize;

#[derive(Deserialize)]
struct Probe {
    mtu: usize,
    data: usize,
    parity: usize,
    delivered: usize,
    fec_errors: u64,
    fec_recovered: u64,
    fec_parity_received: u64,
    packets: Vec<Captured>,
}

#[derive(Deserialize)]
struct Captured {
    sequence: u32,
    kind: u16,
    body: String,
}

fn decode_hex(encoded: &str) -> Vec<u8> {
    encoded
        .as_bytes()
        .as_chunks::<2>()
        .0
        .iter()
        .map(|pair| u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap())
        .collect()
}

#[test]
#[ignore = "needs KCPTUN_GO_WIDE_FEC_PEER built against the pinned Go source"]
fn pinned_go_wide_groups_match_native_parity_and_skip_unaligned_widths() {
    let executable = env::var_os("KCPTUN_GO_WIDE_FEC_PEER").unwrap();
    let result = Command::new(executable).output().unwrap();
    assert!(
        result.status.success(),
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );
    let probes: Vec<Probe> = serde_json::from_slice(&result.stdout).unwrap();
    assert_eq!(probes.len(), 3);
    for (probe, expected_profile) in
        probes
            .into_iter()
            .zip([(254, 3, 162), (254, 3, 163), (252, 5, 98)])
    {
        assert_eq!((probe.data, probe.parity, probe.mtu), expected_profile);
        assert_eq!(probe.delivered, 2 * probe.data * (probe.mtu - 60) + 302);
        assert_eq!(probe.fec_recovered, 0);
        assert_eq!(probe.fec_parity_received, 0);
        let group_width = (probe.data + probe.parity) as u32;
        let capture: BTreeMap<_, _> = probe
            .packets
            .into_iter()
            .map(|packet| (packet.sequence, packet))
            .collect();
        let mut sender = Sender::new(probe.data, probe.parity).unwrap();
        let aligned = (probe.mtu - 34).is_multiple_of(64);
        if !aligned {
            assert!(probe.fec_errors >= 2);
        }
        for sequence in 0..2 * group_width + 1 {
            let index = sequence % group_width;
            if index >= probe.data as u32 {
                continue;
            }
            let original = &capture[&sequence];
            assert_eq!(original.kind, 0xf1);
            let body = decode_hex(&original.body);
            assert_eq!(
                u16::from_le_bytes(body[..2].try_into().unwrap()) as usize,
                body.len()
            );
            let encoded = sender.push(u64::from(sequence), &body[2..]).unwrap();
            assert_eq!(
                Packet::decode(&encoded.data).unwrap(),
                Packet {
                    sequence,
                    shard: Shard::Data(&body[2..]),
                }
            );
            let complete = index == probe.data as u32 - 1;
            let parity = if complete && aligned { probe.parity } else { 0 };
            assert_eq!(encoded.parity.len(), parity);
            if complete && !aligned {
                assert!(
                    (sequence + 1..sequence + 1 + probe.parity as u32)
                        .all(|reserved| !capture.contains_key(&reserved))
                );
            }
            for (index, packet) in encoded.parity.iter().enumerate() {
                let sequence = sequence + 1 + index as u32;
                let captured = &capture[&sequence];
                assert_eq!(captured.kind, 0xf2);
                assert_eq!(
                    Packet::decode(packet).unwrap(),
                    Packet {
                        sequence,
                        shard: Shard::Parity(&decode_hex(&captured.body)),
                    }
                );
            }
        }
    }
}
