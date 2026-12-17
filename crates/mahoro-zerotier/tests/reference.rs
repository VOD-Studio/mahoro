// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Optional cross-language checks against an isolated local fixture.

use mahoro_zerotier::Identity;
use serde_json::{Value, json};
use std::io::Write;
use std::process::{Command, Stdio};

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
    use mahoro_zerotier::packet::{Keys, MAX_SIZE, MIN_SIZE, Packet, Protection, verb};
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
    use mahoro_zerotier::{
        fragment::{self, Path, Reassembler},
        packet::{MAX_SIZE, Packet, verb},
    };
    use std::time::Instant;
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
    use mahoro_zerotier::world::World;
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
    use mahoro_zerotier::{credential::*, wire::Reader};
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
    use mahoro_zerotier::{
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

#[test]
#[ignore = "requires pinned local zerotier-reference fixture"]
fn ethernet_rules_decisions_and_trace_nibbles_match_the_reference() {
    use mahoro_zerotier::{
        config::Config,
        credential::Rule,
        iplink::{Frame, Mac},
        rules::Context,
    };
    let mut vectors = Vec::new();
    let mut v4 = vec![0; 40];
    v4[..2].copy_from_slice(&[0x45, 8]);
    v4[9] = 6;
    v4[12..20].copy_from_slice(&[192, 0, 2, 103, 198, 51, 100, 5]);
    v4[20..24].copy_from_slice(&[1, 187, 0, 80]);
    v4[33] = 2;
    let mut v6 = vec![0; 72];
    v6[..2].copy_from_slice(&[0x60, 128]);
    v6[8..24].copy_from_slice(
        &"2001:db8::1"
            .parse::<std::net::Ipv6Addr>()
            .unwrap()
            .octets(),
    );
    v6[40] = 17;
    v6[48..52].copy_from_slice(&[1, 187, 0, 80]);
    let mut ndp = v6.clone();
    ndp[6] = 58;
    ndp[40] = 135;
    let frames = [
        (0x0800, v4),
        (0x86dd, v6),
        (0x86dd, ndp),
        (0x806, vec![0; 28]),
        (0x86dd, vec![0; 4]),
    ];
    for kind in 0..=63u8 {
        let value = match kind {
            2..=4 => vec![0, 0, 0, 0, 0, 0, 0, 3, 0, 0, 0, 0, 0, 17],
            6 => vec![6],
            24 | 25 => vec![0, 0, 0, 0, 1],
            26 => vec![0, 0],
            27 | 28 => vec![0],
            29 | 30 => vec![2, 3, 4, 5, 6, 7],
            31 | 32 => vec![192, 0, 2, 0, 24],
            33 | 34 => vec![0x20, 1, 0xd, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 64],
            35 => vec![0xff, 8, 8],
            36 => vec![6],
            37 => vec![8, 0],
            38 => vec![135, 0, 1],
            39 | 40 | 42 => vec![0, 50, 0, 90],
            41 => vec![0x10, 0, 0, 0, 0, 0, 0, 0],
            43 => vec![255; 4],
            44..=50 => vec![0, 0, 0, 12, 0, 0, 0, 45],
            51 => vec![0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 128, 0, 0, 0x87],
            _ => vec![],
        };
        for (ether, data) in &frames {
            for variant in 0..8 {
                let mut rules = vec![kind | ((variant & 3) << 6), value.len() as u8];
                rules.extend_from_slice(&value);
                rules.extend_from_slice(if variant & 2 == 0 {
                    &[0, 0, 1, 0]
                } else {
                    &[1, 0, 5, 0]
                });
                vectors.push(json!({"Rules":hex::encode(rules),"Data":hex::encode(data),"EtherType":ether,"Remote":variant&1!=0,"Inbound":variant&2!=0,"Grant":variant&4!=0,"Expired":variant==7}));
            }
        }
    }
    let fixture = reference(&json!({"Case":"config","Rules":vectors}));
    let cfg = &fixture["config"];
    let mut config =
        Config::parse(&hex::decode(cfg["dictionary"].as_str().unwrap()).unwrap()).unwrap();
    let expected = fixture["rules"].as_array().unwrap();
    assert_eq!(expected.len(), vectors.len());
    for (v, expected) in vectors.iter().zip(expected) {
        let bytes = |key: &str| hex::decode(v[key].as_str().unwrap()).unwrap();
        config.rules = Rule::parse(&bytes("Rules")).unwrap();
        config.timestamp = if v["Expired"] == true { 200 } else { 100 };
        let frame = Frame {
            network_id: config.link.network_id,
            source: Mac(0x020304050607),
            destination: Mac::BROADCAST,
            ether_type: v["EtherType"].as_u64().unwrap() as u16,
            payload: bytes("Data"),
        };
        let ctx = Context {
            inbound: v["Inbound"] == true,
            trace: true,
            source: 1,
            destination: 2,
            ownership: &config.ownership,
            local_tags: &config.tags,
            remote_tags: if v["Remote"] == true {
                &config.tags
            } else {
                &[]
            },
            capabilities: if v["Grant"] == true {
                &config.capabilities
            } else {
                &[]
            },
            super_accept: false,
        };
        let d = config.filter(&frame, ctx);
        let tee = d.tees.first();
        let actual = json!([
            d.action as u8,
            d.super_accept,
            tee.map_or(0, |t| t.target),
            tee.map_or(0, |t| t.length),
            tee.is_some_and(|t| t.watch),
            d.redirect,
            d.priority,
            hex::encode(&d.log[..4]),
            d.capability.unwrap_or(0)
        ]);
        assert_eq!(actual, *expected, "{v}");
    }
}

#[test]
#[ignore = "requires pinned local zerotier-reference fixture"]
fn learned_peer_cache_is_interchangeable_and_preserves_only_public_identity() {
    use mahoro_zerotier::state::{CachedPeer, Version};
    let fixture = reference(&json!({"Case":"cache"}));
    let member = Identity::parse(fixture["peer"].as_str().unwrap()).unwrap();
    let bytes = hex::decode(fixture["cache"].as_str().unwrap()).unwrap();
    let decoded = CachedPeer::parse(member.address, &bytes).unwrap();
    let version = Version {
        protocol: 13,
        major: 1,
        minor: 16,
        revision: 2,
    };
    assert_eq!(decoded.version, version);
    assert_eq!(decoded.endpoints.len(), 3);
    assert!(!decoded.identity.has_private());
    let paths = [
        "[::1]:8888",
        "127.0.0.1:9090",
        "127.0.0.1:8080",
        "[::1]:8888",
    ]
    .map(|s| s.parse().unwrap());
    assert_eq!(CachedPeer::encode(&member, version, paths), bytes);
}

#[test]
#[ignore = "requires pinned local zerotier-reference fixture"]
fn pinned_leaf_accepts_encrypted_and_plain_hello_then_aes_echo_and_whois() {
    use mahoro_zerotier::{
        node::{Event, Node, Options, PathKey},
        packet::{Keys, Packet, verb},
        world::{PLANET, Root, World},
    };
    use std::time::{Duration, Instant};
    let fixture = reference(&json!({}));
    let root = Identity::parse(fixture["local"].as_str().unwrap()).unwrap();
    let advertised = Identity::parse(fixture["peer"].as_str().unwrap()).unwrap();
    let local = Identity::generate().unwrap();
    let path = PathKey {
        local_socket: 3,
        endpoint: "192.0.2.1:9993".parse().unwrap(),
    };
    let planet = World {
        kind: PLANET,
        id: 42,
        timestamp: 1,
        signer: *root.public_key(),
        signature: [0; 96],
        roots: vec![Root {
            identity: root.public(),
            endpoints: vec![path.endpoint],
        }],
    };
    let drain = |node: &mut Node| {
        let mut packets = Vec::new();
        while let Some(event) = node.pop_event() {
            if let Event::Send(route, wire) = event {
                assert_eq!(route.endpoint, path.endpoint);
                packets.push(hex::encode(wire));
            }
        }
        packets
    };
    let exchange = |inputs: Vec<String>, known: bool, network: u64| {
        let go = reference(
            &json!({"Case":"exchange","Local":fixture["local"],"Peer":local.public_string(),"Advertised":advertised.public_string(),"Exchange":inputs,"Known":known,"Network":network}),
        );
        go["exchange"]
            .as_array()
            .unwrap()
            .iter()
            .map(|raw| hex::decode(raw.as_str().unwrap()).unwrap())
            .collect::<Vec<_>>()
    };
    for encrypted in [false, true] {
        let mut node = Node::new(Options {
            identity: Some(local.clone()),
            planet: Some(planet.clone()),
            physical_mtu: 510,
            encrypted_hello: encrypted,
            ..Default::default()
        })
        .unwrap();
        let now = Instant::now();
        node.tick(now);
        assert!(!node.online());
        let hello = drain(&mut node);
        assert_eq!(hello.len(), 1);
        let replies = exchange(hello, encrypted, 0);
        assert!(replies.len() >= 2);
        for packet in replies {
            node.process(path, packet, now).unwrap();
        }
        assert!(node.online());
        assert_eq!(node.best_path(root.address), Some(path));
        let _ = drain(&mut node);
        let data = vec![0x55; 2900];
        node.send_echo(root.address, &data).unwrap();
        node.query(advertised.address);
        let echoes = drain(&mut node);
        assert_eq!(echoes.len(), 7);
        let replies = exchange(echoes, true, 0);
        assert!(replies.len() >= 3);
        let keys = Keys::new(local.agree(&root).unwrap());
        let mut reassembler = mahoro_zerotier::fragment::Reassembler::default();
        let mut confirmed = false;
        for packet in replies {
            let route = mahoro_zerotier::fragment::Path {
                socket: 3,
                remote: path.endpoint,
            };
            if let Some(wire) = reassembler
                .accept(local.address, route, packet.clone(), now)
                .unwrap()
            {
                let mut decoded = Packet::parse(wire.data).unwrap();
                decoded.open(&keys, &local).unwrap();
                if decoded.verb() == verb::OK && decoded.payload()[0] == verb::ECHO {
                    assert_eq!(&decoded.payload()[9..], data);
                    confirmed = true;
                }
            }
            node.process(path, packet, now).unwrap();
        }
        assert!(confirmed);
        assert_eq!(node.peer(advertised.address), Some(&advertised));
        use mahoro_zerotier::iplink::{Frame, FrameSender, Mac};
        let nwid = 0xff0a000000000001 | (root.address << 8);
        node.join(nwid).unwrap();
        let frame = Frame {
            network_id: nwid,
            source: Mac::for_address(local.address, nwid),
            destination: Mac::for_address(root.address, nwid),
            ether_type: 0x800,
            payload: vec![0x45; 2500],
        };
        node.send_frame(frame.clone()).unwrap();
        let inputs = drain(&mut node);
        for packet in exchange(inputs, true, nwid) {
            node.process(path, packet, now).unwrap();
        }
        let mut inbound = Vec::new();
        while let Some(event) = node.pop_event() {
            if let Event::Frame(frame) = event {
                inbound.push(frame);
            }
        }
        assert_eq!(
            inbound,
            [Frame {
                source: frame.destination,
                destination: frame.source,
                ..frame
            }]
        );
        // Discover the peer by the IPv4 ARP group and flush the queued
        // broadcast. The Go node echoes the received Ethernet payload.
        let mut arp = vec![0; 28];
        arp[..8].copy_from_slice(&[0, 1, 8, 0, 6, 4, 0, 1]);
        arp[24..].copy_from_slice(&((root.address as u32 & 0xffffff) | 0x0a000000).to_be_bytes());
        let request = Frame {
            network_id: nwid,
            source: Mac::for_address(local.address, nwid),
            destination: Mac::BROADCAST,
            ether_type: 0x806,
            payload: arp.clone(),
        };
        node.send_frame(request).unwrap();
        let mut confirmed = false;
        let mut outbound = drain(&mut node);
        for _ in 0..3 {
            if outbound.is_empty() {
                break;
            }
            for packet in exchange(std::mem::take(&mut outbound), true, nwid) {
                node.process(path, packet, now).unwrap();
            }
            while let Some(event) = node.pop_event() {
                match event {
                    Event::Frame(reply) => {
                        assert_eq!(reply.ether_type, 0x806);
                        assert_eq!(reply.payload, arp);
                        confirmed = true;
                    }
                    Event::Send(_, packet) => outbound.push(hex::encode(packet)),
                    _ => {}
                }
            }
            if confirmed {
                break;
            }
        }
        assert!(confirmed);
        node.tick(now + Duration::from_secs(501));
        assert!(!node.online());
    }

    // The IPv6-only ad-hoc network rejects IPv4. A configured trace
    // receiver gets the rule decision followed by the egress drop.
    use mahoro_zerotier::{
        dictionary::Dictionary,
        iplink::{Frame, FrameSender, Mac},
        trace,
    };
    let mut node = Node::new(Options {
        identity: Some(local.clone()),
        planet: Some(planet),
        remote_trace_target: root.address,
        remote_trace_level: trace::RULES,
        ..Default::default()
    })
    .unwrap();
    let now = Instant::now();
    node.tick(now);
    for packet in exchange(drain(&mut node), false, 0) {
        node.process(path, packet, now).unwrap();
    }
    let network_id = 0xff00_50ff_ff00_0000;
    node.join(network_id).unwrap();
    let _ = drain(&mut node);
    let frame = Frame {
        network_id,
        source: Mac::for_address(local.address, network_id),
        destination: Mac::for_address(root.address, network_id),
        ether_type: 0x800,
        payload: vec![0x45; 340],
    };
    assert!(node.send_frame(frame).is_err());
    let keys = Keys::new(local.agree(&root).unwrap());
    let mut events = Vec::new();
    for wire in drain(&mut node) {
        let mut packet = Packet::parse(hex::decode(&wire).unwrap()).unwrap();
        packet.open(&keys, &root).unwrap();
        packet.uncompress().unwrap();
        assert_eq!(packet.verb(), verb::REMOTE_TRACE);
        for record in trace::records(packet.payload()) {
            let entry = Dictionary::parse(record).unwrap();
            assert_eq!(entry.uint("networkId", 0), network_id);
            assert_eq!(entry.uint("frameLength", 0), 340);
            if entry.get("event") == b"2006" {
                assert_eq!(entry.uint("filterResult", 1), 0);
                assert_eq!(entry.get("frameData"), [0x45; 256]);
            } else {
                assert_eq!(entry.get("reason"), b"filter blocked");
            }
            events.push(entry.get("event").to_vec());
        }
    }
    assert_eq!(events, [b"2006", b"2000"]);
}

#[test]
#[ignore = "requires pinned local zerotier-reference fixture"]
fn controller_membership_denial_authentication_and_recovery() {
    use mahoro_zerotier::{
        dictionary::Writer,
        node::{Event, Failure, Node, Options, PathKey},
        packet::{Keys, Packet, Protection, verb},
        world::{PLANET, Root, World},
    };
    let member = Identity::generate().unwrap();
    let fixture =
        reference(&json!({"Case":"credentials","Peer":member.secret_string().unwrap().as_str()}));
    let controller = Identity::parse(fixture["public"].as_str().unwrap()).unwrap();
    let path = PathKey {
        local_socket: 5,
        endpoint: "192.0.2.42:9993".parse().unwrap(),
    };
    let planet = World {
        kind: PLANET,
        id: 42,
        timestamp: 1,
        signer: *controller.public_key(),
        signature: [0; 96],
        roots: vec![Root {
            identity: controller.clone(),
            endpoints: vec![path.endpoint],
        }],
    };
    let mut node = Node::new(Options {
        identity: Some(member.clone()),
        planet: Some(planet),
        ..Options::default()
    })
    .unwrap();
    let network = (controller.address << 24) | 42;
    let keys = Keys::new(member.agree(&controller).unwrap());
    let submit = |node: &mut Node, kind: u8, body: &[u8]| {
        let mut packet = Packet::new(member.address, controller.address, kind, body).unwrap();
        packet.seal(&keys, Protection::Aes).unwrap();
        node.process(path, packet.into_bytes(), std::time::Instant::now())
            .unwrap();
        let mut states = Vec::new();
        while let Some(event) = node.pop_event() {
            match event {
                Event::Configured(cfg) => states.push(format!("ready:{}", cfg.revision)),
                Event::NetworkFailure(Failure::AuthenticationRequired(auth)) => {
                    states.push(auth.login_url().unwrap().to_owned())
                }
                Event::NetworkFailure(failure) => states.push(failure.error(network)),
                _ => {}
            }
        }
        states
    };
    node.join(network).unwrap();
    assert!(node.config().is_none());
    let mut writer = Writer::default();
    for (key, value) in [
        ("v", 7),
        ("nwid", network),
        ("ts", 100),
        ("r", 37),
        ("id", member.address),
    ] {
        writer.uint(key, value).unwrap();
    }
    for (key, name) in [("C", "membership"), ("COO", "ownership"), ("TAG", "tag")] {
        writer
            .write(
                key,
                &hex::decode(fixture["credentials"][name].as_str().unwrap()).unwrap(),
            )
            .unwrap();
    }
    writer.write("I", &[4, 10, 1, 2, 3, 0, 24]).unwrap();
    let bytes = writer.finish();
    let mut body = network.to_be_bytes().to_vec();
    body.extend_from_slice(&(bytes.len() as u16).to_be_bytes());
    body.extend_from_slice(&bytes);
    assert_eq!(submit(&mut node, verb::NETWORK_CONFIG, &body), ["ready:37"]);
    assert!(submit(&mut node, verb::NETWORK_CONFIG, &body).is_empty());
    assert_eq!(
        node.config().unwrap().link.assigned[0].to_string(),
        "10.1.2.3/24"
    );
    let mut denial = vec![verb::NETWORK_CONFIG_REQUEST, 0, 0, 0, 0, 0, 0, 0, 1, 7];
    denial.extend_from_slice(&network.to_be_bytes());
    assert_eq!(
        submit(&mut node, verb::ERROR, &denial),
        ["ZeroTier network access denied"]
    );
    assert!(node.config().is_none());
    assert!(submit(&mut node, verb::ERROR, &denial).is_empty());
    node.refresh().unwrap();
    assert_eq!(
        submit(&mut node, verb::ERROR, &denial),
        ["ZeroTier network access denied"]
    );
    denial[9] = 9;
    let auth = b"aU=https://controller.invalid/request";
    denial.extend_from_slice(&(auth.len() as u16).to_be_bytes());
    denial.extend_from_slice(auth);
    assert_eq!(
        submit(&mut node, verb::ERROR, &denial),
        ["https://controller.invalid/request"]
    );
    assert_eq!(submit(&mut node, verb::NETWORK_CONFIG, &body), ["ready:37"]);
    // A signed revocation also invalidates an equally old membership credential.
    let remote =
        reference(&json!({"Case":"credentials","Local":fixture["local"],"Peer":fixture["local"]}));
    let claim = |name: &str| hex::decode(remote["credentials"][name].as_str().unwrap()).unwrap();
    let send_claim = |node: &mut Node, body: &[u8], secs: u64| {
        let mut packet = Packet::new(
            member.address,
            controller.address,
            verb::NETWORK_CREDENTIALS,
            body,
        )
        .unwrap();
        packet.seal(&keys, Protection::Salsa).unwrap();
        node.process(
            path,
            packet.into_bytes(),
            std::time::Instant::now() + std::time::Duration::from_secs(secs),
        )
        .unwrap();
    };
    assert!(!node.allows(controller.address));
    let membership = claim("membership");
    send_claim(&mut node, &membership, 0);
    assert!(node.allows(controller.address));
    let mut revocation = vec![0, 0, 0, 0, 0, 0, 1];
    revocation.extend_from_slice(&claim("revocation"));
    revocation.extend_from_slice(&[0; 2]);
    send_claim(&mut node, &revocation, 0);
    assert!(node.allows(controller.address));
    send_claim(&mut node, &revocation, 2);
    assert!(!node.allows(controller.address));
    send_claim(&mut node, &membership, 4);
    assert!(!node.allows(controller.address));
}
