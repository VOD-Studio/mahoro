use base64::{Engine, engine::general_purpose::STANDARD};
use mahoro_crypto::legacy_digest::DigestKind;
use mahoro_crypto::shadowsocks::{evp_bytes_to_key_md5, list_cipher};
use serde_json::Value;

#[test]
fn cipher_registry_and_keys_match_mihomo() {
    let cases = include_str!("../../../tests/fixtures/ss-core.jsonl");
    assert_eq!(cases.lines().count(), 61);
    for line in cases.lines() {
        let case: Value = serde_json::from_str(line).unwrap();
        match case["fn"].as_str().unwrap() {
            "ListCipher" => assert_eq!(
                serde_json::json!(list_cipher().collect::<Vec<_>>()),
                case["ok"]
            ),
            "Kdf" => {
                let password = case["args"][0].as_str().unwrap();
                let length: usize = serde_json::from_value(case["args"][1].clone()).unwrap();
                // Go represents a zero-length key as a nil slice.
                let expected = STANDARD
                    .decode(case["ok"].as_str().unwrap_or_default())
                    .unwrap();
                assert_eq!(
                    evp_bytes_to_key_md5(password.as_bytes(), length),
                    expected,
                    "{line}"
                );
            }
            _ => panic!("unknown vector {line}"),
        }
    }
}

#[test]
fn ssr_digests_and_macs_match_mihomo() {
    let cases = include_str!("../../../tests/fixtures/ssr-tools.jsonl");
    assert_eq!(cases.lines().count(), 241);
    for line in cases.lines() {
        let case: Value = serde_json::from_str(line).unwrap();
        let args: Vec<Vec<u8>> = serde_json::from_value(case["args"].clone()).unwrap();
        let digest = match case["fn"].as_str().unwrap() {
            "MD5Sum" => DigestKind::Md5.sum(&args[0]),
            "SHA1Sum" => DigestKind::Sha1.sum(&args[0]),
            "HmacMD5" => DigestKind::Md5.tag::<16>(&args[0], &args[1]).to_vec(),
            "HmacSHA1" => DigestKind::Sha1.tag::<20>(&args[0], &args[1]).to_vec(),
            _ => panic!("unknown vector {line}"),
        };
        assert_eq!(STANDARD.encode(digest), case["ok"], "{line}");
    }
}
