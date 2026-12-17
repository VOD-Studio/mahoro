use std::env;
use std::fs;
use std::io::Write;
use std::process::{Command, Stdio};

use base64::{Engine as _, engine::general_purpose::STANDARD};
use mahoro_kcptun_snappy::{Decoder, Encoder};
use serde::Deserialize;

#[derive(Deserialize)]
struct Profile {
    name: String,
    writes: Vec<WriteCase>,
}

#[derive(Deserialize)]
struct WriteCase {
    regions: Vec<Region>,
    wire: String,
}

#[derive(Deserialize)]
struct Region {
    length: usize,
    #[serde(default)]
    pattern: String,
    #[serde(default)]
    seed: u32,
}

impl Region {
    fn append_to(self, output: &mut Vec<u8>) {
        if self.seed == 0 {
            output.extend(self.pattern.bytes().cycle().take(self.length));
        } else {
            let mut state = self.seed;
            for _ in 0..self.length {
                state ^= state << 13;
                state ^= state >> 17;
                state ^= state << 5;
                output.push(state as u8);
            }
        }
    }
}

fn profiles() -> Vec<Profile> {
    let vectors = env::var_os("KCPTUN_SNAPPY_GO_VECTORS").map_or_else(
        || include_str!("vectors.json").to_owned(),
        |path| fs::read_to_string(path).expect("read live pinned Go vectors"),
    );
    serde_json::from_str(&vectors).expect("deserialize pinned Go vectors")
}

fn chunk_kinds(mut wire: &[u8]) -> Vec<u8> {
    let mut kinds = Vec::new();
    while !wire.is_empty() {
        let (&[kind, low, mid, high], payload) = wire.split_first_chunk::<4>().unwrap();
        let length = u32::from_le_bytes([low, mid, high, 0]) as usize;
        kinds.push(kind);
        wire = &payload[length..];
    }
    kinds
}

fn decode_fragmented(wire: &[u8]) -> Vec<u8> {
    let mut decoder = Decoder::default();
    let mut decoded = Vec::new();
    let mut consumed = 0;
    let mut available = 0;
    for count in [1, 2, 7, 257, 1024].into_iter().cycle() {
        if available == wire.len() {
            break;
        }
        available = (available + count).min(wire.len());
        let mut remaining = &wire[consumed..available];
        while decoder.decode_chunk(&mut remaining, &mut decoded).unwrap() {}
        consumed = available - remaining.len();
    }
    assert_eq!(consumed, wire.len(), "decoder left input unread");
    decoded
}

fn assert_equal(actual: &[u8], expected: &[u8], name: &str) {
    if actual != expected {
        let first_diff = actual
            .iter()
            .zip(expected)
            .position(|(left, right)| left != right)
            .unwrap_or(actual.len().min(expected.len()));
        panic!(
            "{name} first differs at {first_diff}, actual length {}, reference length {}",
            actual.len(),
            expected.len()
        );
    }
}

fn check_go_read(wire: &[u8], expected: &[u8], name: &str) {
    let Some(probe) = env::var_os("KCPTUN_SNAPPY_GO_PROBE") else {
        return;
    };
    let mut child = Command::new(probe)
        .arg("decode")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("start pinned Go Kcptun decoder");
    child.stdin.take().unwrap().write_all(wire).unwrap();
    let output = child.wait_with_output().unwrap();
    assert!(
        output.status.success(),
        "{name}: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_equal(&output.stdout, expected, name);
}

#[test]
fn framed_writes_match_pinned_go_and_decode_reciprocally() {
    let profiles = profiles();
    assert_eq!(profiles.len(), 10);
    let mut seen_kinds = [false; 2];
    for profile in profiles {
        let mut actual = Vec::new();
        let mut recorded = Vec::new();
        let mut plain = Vec::new();
        let mut encoder = Encoder::default();
        let mut has_identifier = false;
        for (index, write) in profile.writes.into_iter().enumerate() {
            let mut data = Vec::new();
            for region in write.regions {
                region.append_to(&mut data);
            }
            let expected = STANDARD.decode(write.wire).unwrap();
            let start = actual.len();
            encoder.encode_write(&data, &mut actual);
            let encoded = &actual[start..];
            assert_equal(encoded, &expected, &profile.name);

            let kinds = chunk_kinds(encoded);
            let mut data_chunks = kinds.as_slice();
            if !data.is_empty() && !has_identifier {
                assert_eq!(data_chunks.first(), Some(&0xff), "{}", profile.name);
                data_chunks = &data_chunks[1..];
                has_identifier = true;
            }
            assert_eq!(
                data_chunks.len(),
                data.len().div_ceil(65_536),
                "{}",
                profile.name
            );
            for &kind in data_chunks {
                assert!(kind < 2, "unexpected chunk type {kind}");
                seen_kinds[usize::from(kind)] = true;
            }
            if profile.name == "compression-cutoff" {
                // Savings immediately below, at, and above the encoder's cutoff.
                assert_eq!(data_chunks, &[u8::from(index < 2)]);
            }

            plain.extend_from_slice(&data);
            recorded.extend_from_slice(&expected);
        }
        assert_equal(&decode_fragmented(&recorded), &plain, &profile.name);
        check_go_read(&actual, &plain, &profile.name);
    }
    assert_eq!(seen_kinds, [true, true]);
}
