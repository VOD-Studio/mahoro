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

#[test]
#[ignore = "requires the pinned Go fixture"]
fn physical_fragmentation_matches_go_and_reassembles_in_reverse_order() {
    use std::time::Instant;
    use zerotier_rs::{
        fragment::{self, Path, Reassembler},
        packet::{MAX_SIZE, Packet, verb},
    };
    let mut vectors = Vec::new();
    for mtu in [510, 600, 1432, 1500, 10324] {
        for size in [
            28,
            mtu - 1,
            mtu,
            mtu + 1,
            2 * mtu - 16,
            2 * mtu - 15,
            7 * mtu - 96,
            7 * mtu - 95,
            MAX_SIZE,
        ] {
            if size > MAX_SIZE {
                continue;
            }
            let bytes: Vec<_> = (0..size - 28).map(|index| index as u8).collect();
            let mut packet = Packet::new(42, 16, verb::FRAME, &bytes).unwrap();
            packet.set_fragmented(size > mtu);
            vectors.push(json!({"Data":hex::encode(packet.bytes()), "MTU":mtu}));
        }
    }
    let result = reference(&json!({"Fragments":vectors}));
    let returned = result["fragments"].as_array().unwrap();
    assert_eq!(returned.len(), vectors.len());
    for (vector, want) in vectors.iter().zip(returned) {
        let mtu = vector["MTU"].as_u64().unwrap() as usize;
        let data = hex::decode(vector["Data"].as_str().unwrap()).unwrap();
        let actual = fragment::split(data.clone(), mtu);
        if want.is_null() {
            assert!(actual.is_err());
            continue;
        }
        let mut receiver = Reassembler::default();
        let path = Path {
            socket: 37,
            remote: "127.0.0.1:9993".parse().unwrap(),
        };
        let expected = want.as_array().unwrap();
        let parts = actual.unwrap();
        assert_eq!(parts.len(), expected.len());
        let mut received = None;
        for (index, piece) in parts.into_iter().enumerate().rev() {
            assert!(hex::encode(&piece) == expected[index]);
            received = receiver.accept(42, path, piece, Instant::now()).unwrap();
            assert_eq!(received.is_some(), index == 0);
        }
        assert_eq!(received.unwrap().data, data);
    }
}

#[test]
#[ignore = "requires the pinned Go fixture"]
fn world_updates_require_the_expected_signature_and_timestamp() {
    use zerotier_rs::world::World;
    let result = reference(&json!({"Case":"world"}));
    assert_eq!(
        hex::encode(World::default_planet().unwrap().serialize(false).unwrap()),
        result["earth"]
    );
    for name in ["planet", "moon"] {
        let bytes = hex::decode(result[name].as_str().unwrap()).unwrap();
        let (current, consumed) = World::parse(&bytes).unwrap();
        current.validate_roots().unwrap();
        assert_eq!(consumed, bytes.len());
        assert_eq!(current.serialize(false).unwrap(), bytes);
        assert_eq!(World::planet(&bytes).is_ok(), name == "planet");
        let bytes = hex::decode(result[format!("{name}_update")].as_str().unwrap()).unwrap();
        let (mut update, _) = World::parse(&bytes).unwrap();
        assert!(current.accepts(&update));
        assert!(!update.accepts(&current));
        update.signature[4] ^= 1;
        assert!(!current.accepts(&update));
    }
}

#[test]
#[ignore = "requires pinned local zerotier-reference fixture"]
fn controller_credentials_verify_and_reject_modified_claims() {
    use zerotier_rs::{credential::*, wire::Reader};
    let fixture = reference(&json!({"Case":"credentials"}));
    let issuer = Identity::parse(fixture["public"].as_str().unwrap()).unwrap();
    let member = Identity::parse(fixture["peer"].as_str().unwrap()).unwrap();
    let encoded = &fixture["credentials"];
    let bytes = |key: &str| hex::decode(encoded[key].as_str().unwrap()).unwrap();
    let membership = Membership::legacy(encoded["legacy"].as_str().unwrap().as_bytes()).unwrap();
    assert_eq!(membership.bytes(), bytes("membership"));
    let certificate = Membership::read(&mut Reader::new(&bytes("membership"))).unwrap();
    assert!(certificate.verify(&issuer));
    assert!(certificate.agrees_with(&membership, &member));
    assert!(!certificate.agrees_with(&membership, &issuer));
    assert_eq!(certificate.timestamp(), 100);
    assert_eq!(certificate.issued_to(), member.address);
    let lookup = |id| {
        if id == issuer.address {
            Some(&issuer)
        } else if id == member.address {
            Some(&member)
        } else {
            None
        }
    };
    for (name, kind) in [
        ("capability", CAPABILITY),
        ("tag", TAG),
        ("ownership", OWNERSHIP),
        ("revocation", REVOCATION),
    ] {
        let mut encoded = bytes(name);
        for i in 0..encoded.len() {
            assert!(Credential::read(&mut Reader::new(&encoded[..i]), kind).is_err());
        }
        let claim = Credential::read(&mut Reader::new(&encoded), kind).unwrap();
        assert_eq!(claim.network_id, certificate.network_id());
        assert_eq!(claim.bytes(), encoded);
        assert_eq!(claim.issued_to(), member.address);
        assert_eq!(claim.verify(lookup), Ok(true));
        assert_eq!(claim.verify(|_| None), Err(issuer.address));
        assert_eq!(claim.kind(), kind);
        if kind == CAPABILITY {
            assert_eq!(
                claim.verify(|id| (id == issuer.address).then_some(&issuer)),
                Err(member.address)
            );
        }
        if kind == OWNERSHIP {
            assert!(claim.owns_mac([2, 3, 4, 5, 6, 7]));
            for ip in ["192.0.2.103", "::ffff:192.0.2.103", "2001:db8::1"] {
                assert!(claim.owns_ip(ip.parse().unwrap()));
            }
            assert!(!claim.owns_ip("192.0.2.104".parse().unwrap()));
        }
        encoded[if kind == REVOCATION { 28 } else { 14 }] ^= 1;
        assert_eq!(
            Credential::read(&mut Reader::new(&encoded), kind)
                .unwrap()
                .verify(lookup),
            Ok(false)
        );
    }
}

#[test]
#[ignore = "requires pinned local zerotier-reference fixture"]
fn network_config_interoperates_with_legacy_and_signed_fragmented_updates() {
    use zerotier_rs::{
        config::{ACTIVE_BRIDGE, Config, request},
        config_updates::{Change, Updates},
    };
    let fixture = reference(&json!({"Case":"config"}));
    let issuer = Identity::parse(fixture["public"].as_str().unwrap()).unwrap();
    let member = Identity::parse(fixture["peer"].as_str().unwrap()).unwrap();
    let encoded = &fixture["config"];
    let bytes = |key: &str| hex::decode(encoded[key].as_str().unwrap()).unwrap();
    let network = (issuer.address << 24) | 42;
    let now = std::time::Instant::now();
    let mut updates = Updates::default();
    let mut part = bytes("chunk1");
    let receive = |updates: &mut Updates, payload: &[u8]| {
        updates.receive(network, 1, member.address, payload, Some(&issuer), now)
    };
    assert_eq!(
        receive(&mut updates, &part).unwrap(),
        Change {
            propagate: true,
            complete: None
        }
    );
    assert_eq!(receive(&mut updates, &part).unwrap(), Change::default());
    part[20] ^= 1;
    assert!(receive(&mut updates, &part).is_err());
    assert_eq!(
        receive(&mut updates, &bytes("chunk0")).unwrap(),
        Change {
            propagate: true,
            complete: Some(123)
        }
    );
    let data = updates.data(123).unwrap();
    assert_eq!(data, bytes("dictionary"));
    let config = Config::parse(data).unwrap();
    let old = Config::parse(encoded["legacy"].as_str().unwrap().as_bytes()).unwrap();
    assert!(old.managed_addresses_equal(&config));
    assert_eq!(old.rules.len(), 4);
    assert!(old.is_specialist(0x1234567890, ACTIVE_BRIDGE));
    assert_eq!(old.membership, config.membership);
    assert_eq!(old.link.flags, 6);
    assert_eq!(config.dns_domain, "private.invalid");
    assert_eq!(config.dns_servers[0].to_string(), "[2001:db8::53]:5353");
    assert_eq!(config.name, "a=b\nc");
    assert_eq!(config.authentication.provider, "default");
    assert_eq!(config.link.mtu, 1280);
    assert_eq!(config.link.routes[0].target.to_string(), "0.0.0.0/0");
    assert_eq!(config.link.routes[0].metric, 2);
    assert!(config.for_node(network, member.address));
    assert_eq!(
        config.verify(|id| (id == issuer.address).then_some(&issuer)),
        Err(member.address)
    );
    assert_eq!(
        config.verify(|id| Some(if id == issuer.address {
            &issuer
        } else {
            &member
        })),
        Ok(true)
    );
    let payload = request(network, Some(&config)).unwrap();
    assert_eq!(&payload[10..payload.len() - 16], bytes("metadata"));
    updates.finish(123, true);
    assert_eq!(
        receive(&mut updates, &bytes("chunk0")).unwrap(),
        Change::default()
    );
}
