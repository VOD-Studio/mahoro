use mahoro_rules::wildcard;
use serde_json::Value;

#[test]
fn byte_wildcards_match_mihomo() {
    let cases = include_str!("../../../tests/fixtures/wildcard.jsonl");
    assert_eq!(cases.lines().count(), 272);
    for line in cases.lines() {
        let case: Value = serde_json::from_str(line).unwrap();
        let pattern = case["args"][0].as_str().unwrap();
        let input = case["args"][1].as_str().unwrap();
        assert_eq!(
            wildcard::r#match(pattern, input),
            case["ok"].as_bool().unwrap(),
            "{line}"
        );
    }
}
