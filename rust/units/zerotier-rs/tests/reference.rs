// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Optional cross-language checks against an isolated local fixture.

use serde_json::{Value, json};
use std::io::Write;
use std::process::{Command, Stdio};
use zerotier_rs::Identity;

fn reference(input: &Value) -> Value {
    let mut child = Command::new(
        std::env::var_os("MAHORO_ZEROTIER_REFERENCE").expect("set MAHORO_ZEROTIER_REFERENCE"),
    )
    .stdin(Stdio::piped())
    .stdout(Stdio::piped())
    .spawn()
    .unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(input.to_string().as_bytes())
        .unwrap();
    let output = child.wait_with_output().unwrap();
    assert!(output.status.success());
    serde_json::from_slice(&output.stdout).unwrap()
}

#[test]
#[ignore = "requires the pinned Go fixture"]
fn identities_interoperate_in_both_directions() {
    let message = b"local network control";
    let request = json!({"Message":hex::encode(message)});
    let go = reference(&request);
    let peer = Identity::parse(go["public"].as_str().unwrap()).unwrap();
    let native = Identity::generate().unwrap();
    let rust = reference(&json!({
        "Local": native.secret_string().unwrap().as_str(),
        "Peer": peer.public_string(),
        "Message": hex::encode(message)
    }));
    for vector in [go, rust] {
        let local = Identity::parse(vector["local"].as_str().unwrap()).unwrap();
        let remote = Identity::parse(vector["peer"].as_str().unwrap()).unwrap();
        local.validate().unwrap();
        remote.validate().unwrap();
        assert_eq!(local.public_string(), vector["public"]);
        let mut wire = Vec::new();
        for (secret, name) in [(false, "public_wire"), (true, "wire")] {
            wire.clear();
            local.append_binary(&mut wire, secret);
            assert!(hex::encode(&wire) == vector[name]);
            let (decoded, consumed) = Identity::parse_binary(&wire).unwrap();
            assert_eq!(decoded, local);
            assert_eq!(consumed, wire.len());
            assert_eq!(decoded.has_private(), secret);
        }
        assert!(hex::encode(local.agree(&remote).unwrap().as_ref()) == vector["agreement"]);
        let mut signature = local.sign(message).unwrap();
        assert_eq!(hex::encode(signature), vector["signature"]);
        assert!(local.public().verify(message, &signature));
        signature[95] ^= 1;
        assert!(!local.verify(message, &signature));
    }
}
