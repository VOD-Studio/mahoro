use mahoro_common::murmur3::{Murmur32, sum32, sum32_with_seed};
use serde_json::Value;

#[test]
fn one_shot_and_streaming_match_mihomo() {
    let cases = include_str!("../../../tests/fixtures/murmur3.jsonl");
    assert_eq!(cases.lines().count(), 109);
    for line in cases.lines() {
        let case: Value = serde_json::from_str(line).unwrap();
        let args = &case["args"];
        let data: Vec<u8> = serde_json::from_value(args[0].clone()).unwrap();
        let expected: u32 = serde_json::from_value(case["ok"].clone()).unwrap();
        let seed = match case["fn"].as_str().unwrap() {
            "Sum32" => {
                assert_eq!(sum32(&data), expected, "{line}");
                0
            }
            "Sum32WithSeed" => serde_json::from_value(args[1].clone()).unwrap(),
            _ => panic!("unknown vector {line}"),
        };
        assert_eq!(sum32_with_seed(&data, seed), expected, "{line}");
        let mut hash = Murmur32::with_seed(seed);
        for block in data.chunks(3) {
            hash.write(block);
        }
        assert_eq!(hash.sum32(), expected, "{line}");
    }
}
