use std::io;
use std::time::Duration;

use openvpn_framing_rs::push::PushStream;
use serde_json::Value;

#[test]
fn continuation_and_deferred_auth_match_pinned_go_stream() {
    let corpus: Vec<Value> = serde_json::from_str(include_str!("go-push-stream.json")).unwrap();
    let mut stream = PushStream::default();
    let mut name = "";
    for step in &corpus {
        let new_name = step["name"].as_str().unwrap();
        if name != new_name {
            stream = PushStream::default();
            name = new_name;
        }
        let bytes = hex::decode(step["chunk"].as_str().unwrap()).unwrap();
        let reply = stream.input(&bytes);
        match step["state"].as_str().unwrap() {
            "pending" => assert!(reply.unwrap().is_none(), "{name}"),
            "ready" => {
                let reply = reply.unwrap().expect("expected a complete PUSH_REPLY");
                assert_eq!(strings(&reply.prefixes), list(&step["prefixes"]), "{name}");
                assert_eq!(strings(&reply.routes), list(&step["routes"]), "{name}");
                assert_eq!(strings(&reply.dns), list(&step["dns"]), "{name}");
                assert_eq!(reply.data_ciphers, list(&step["ciphers"]), "{name}");
                assert_eq!(reply.cipher, step["cipher"].as_str().unwrap(), "{name}");
                assert_eq!(
                    u64::from(reply.peer_id),
                    step["peer"].as_u64().unwrap(),
                    "{name}"
                );
                assert_eq!(
                    reply.redirect,
                    step["redirect"].as_bool().unwrap(),
                    "{name}"
                );
                assert_eq!(
                    reply.block_ipv6,
                    step["block_ipv6"].as_bool().unwrap(),
                    "{name}"
                );
                assert_eq!(
                    u64::from(reply.continuation),
                    step["continuation"].as_u64().unwrap(),
                    "{name}"
                );
                let (user, token) = reply.auth_token().unwrap_or((&[], ""));
                assert_eq!(
                    user,
                    step["token_user"].as_str().unwrap().as_bytes(),
                    "{name}"
                );
                assert_eq!(token, step["token"].as_str().unwrap(), "{name}");
                assert_eq!(
                    stream.auth_pending_timeout(),
                    step["timeout"].as_u64().map(Duration::from_secs),
                    "{name}"
                );
                let tail = std::mem::take(&mut stream).into_remainder();
                assert_eq!(hex::encode(tail), step["tail"].as_str().unwrap(), "{name}");
                continue;
            }
            "auth" => {
                assert_eq!(reply.err().unwrap().kind(), io::ErrorKind::PermissionDenied);
                continue;
            }
            "closed" => {
                assert_eq!(
                    reply.err().unwrap().kind(),
                    io::ErrorKind::ConnectionAborted
                );
                continue;
            }
            _ => panic!("unknown fixture outcome"),
        }
        assert_eq!(
            stream.auth_pending_timeout(),
            step["timeout"].as_u64().map(Duration::from_secs),
            "{name}"
        );
    }
    assert_eq!(corpus.len(), 11);
}

fn strings<T: ToString>(values: &[T]) -> Vec<String> {
    values.iter().map(ToString::to_string).collect()
}

fn list(value: &Value) -> Vec<&str> {
    value
        .as_array()
        .into_iter()
        .flatten()
        .map(|item| item.as_str().unwrap())
        .collect()
}
