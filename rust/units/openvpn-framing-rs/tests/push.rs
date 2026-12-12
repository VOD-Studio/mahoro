use std::fmt::Display;

use openvpn_framing_rs::push::PushReply;
use serde_json::{Value, json};

fn display(values: &[impl Display]) -> Vec<String> {
    values.iter().map(ToString::to_string).collect()
}

#[test]
fn pinned_go_push_options_match() {
    let cases = serde_json::from_str::<Vec<Value>>(include_str!("go-push.json")).unwrap();
    assert_eq!(cases.len(), 9);
    for expected in cases {
        let name = expected["name"].as_str().unwrap();
        let message = expected["message"].as_str().unwrap();
        let actual = PushReply::parse(message).unwrap();
        let (user, token) = actual.auth_token().unwrap_or_default();
        assert_eq!(
            json!({
                "name": name,
                "message": message,
                "prefixes": display(&actual.prefixes),
                "routes": display(&actual.routes),
                "dns": display(&actual.dns),
                "peer_id": actual.peer_id,
                "redirect": actual.redirect,
                "block_ipv6": actual.block_ipv6,
                "data_ciphers": actual.data_ciphers,
                "cipher": actual.cipher,
                "continuation": actual.continuation,
                "auth_user": std::str::from_utf8(user).unwrap(),
                "auth_token": token,
            }),
            expected,
            "{name}"
        );
    }
}

#[test]
fn continuation_segments_can_omit_address_assignment() {
    let message = "PUSH_REPLY,route 198.51.100.0 255.255.255.0,push-continuation 1";
    let segment = PushReply::parse_segment(message).unwrap();
    assert!(segment.prefixes.is_empty());
    assert_eq!(display(&segment.routes), ["198.51.100.0/24"]);
    assert_eq!(segment.continuation, 1);
    assert_eq!(
        PushReply::parse(message).err().unwrap().to_string(),
        "openvpn push reply missing ifconfig address"
    );
}
