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

#[test]
#[ignore = "requires the pinned Go fixture"]
fn packet_modes_are_bidirectionally_compatible_at_block_boundaries() {
    use zerotier_rs::packet::{Keys, MAX_SIZE, MIN_SIZE, Packet, Protection, verb};
    let data = reference(&json!({}));
    let local = Identity::parse(data["local"].as_str().unwrap()).unwrap();
    let peer = Identity::parse(data["peer"].as_str().unwrap()).unwrap();
    let keys = Keys::new(local.agree(&peer).unwrap());
    let mut cases = Vec::new();
    for mode in ["plain", "salsa", "aes", "extended"] {
        for size in [
            0,
            1,
            7,
            15,
            16,
            17,
            31,
            32,
            33,
            63,
            64,
            65,
            255,
            1248,
            MAX_SIZE - MIN_SIZE - 32,
        ] {
            for compress in [false, true] {
                let mut data = vec![0x13; size];
                if !compress {
                    getrandom::fill(&mut data).unwrap();
                }
                let mut packet =
                    Packet::new(local.address, peer.address, verb::HELLO, &data).unwrap();
                let plain = hex::encode(packet.bytes());
                if compress {
                    packet.compress().unwrap();
                }
                let protection = match mode {
                    "salsa" => Protection::Salsa,
                    "aes" => Protection::Aes,
                    "extended" => Protection::Extended(&local),
                    _ => Protection::Authenticated,
                };
                packet.seal(&keys, protection).unwrap();
                cases.push(json!({"Plain":plain,"Mode":mode,"Compress":compress,"Wire":hex::encode(packet.bytes())}));
            }
        }
    }
    let output = reference(&json!({"Local":data["local"],"Peer":data["peer"],"Packets":cases}));
    let returned = output["packets"].as_array().unwrap();
    assert_eq!(returned.len(), cases.len());
    for (i, (case, response)) in cases.iter().zip(returned).enumerate() {
        let mut original =
            Packet::parse(hex::decode(case["Plain"].as_str().unwrap()).unwrap()).unwrap();
        let mut wire = hex::decode(response["wire"].as_str().unwrap()).unwrap();
        if case["Mode"] != "extended" && case["Compress"] == false {
            assert!(hex::encode(&wire) == case["Wire"], "wire {i}");
        }
        wire[18] |= 3;
        let mut received = Packet::parse(wire.clone()).unwrap();
        received.open(&keys, &local).unwrap();
        received.uncompress().unwrap();
        assert_eq!(received.verb(), verb::HELLO);
        assert_eq!(received.payload(), original.payload(), "decode {i}");
        assert!(
            hex::encode(original.payload()) == response["payload"],
            "encode {i}"
        );
        original
            .crypt_field(&keys, MIN_SIZE, original.payload().len())
            .unwrap();
        assert!(
            hex::encode(original.bytes()) == response["field"],
            "crypt field {i}"
        );
        wire[27] ^= 1;
        assert!(
            Packet::parse(wire).unwrap().open(&keys, &local).is_err(),
            "corrupt {i}"
        );
    }
}
