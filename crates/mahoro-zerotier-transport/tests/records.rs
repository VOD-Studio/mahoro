// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

use std::net::SocketAddr;
use std::time::{Duration, Instant};

use mahoro_zerotier_transport::tcpfallback::{
    Policy, Record, direct_evidence, eligible, encode_packet, hello_record, read_record,
    write_record,
};
use serde_json::Value;

fn blob(v: &Value) -> Vec<u8> {
    let mut bytes = hex::decode(v[0].as_str().unwrap()).unwrap();
    bytes.resize(bytes.len() + v[1].as_u64().unwrap() as usize, 0xa5);
    bytes
}

#[tokio::test]
async fn records_and_decisions_match_the_pinned_go_package() {
    let mut policies = [Policy::new(false), Policy::new(true)];
    let start = Instant::now();
    for line in include_str!("records.jsonl").lines() {
        let value: Value = serde_json::from_str(line).unwrap();
        if let Some(ip) = value["ip"].as_str() {
            let ip = ip.parse::<SocketAddr>().unwrap();
            let size = value["size"].as_u64().unwrap() as usize;
            assert_eq!(eligible(ip, size), value["eligible"], "{line}");
            assert_eq!(direct_evidence(ip, size), value["direct"], "{line}");
        } else if let Some(op) = value["op"].as_str() {
            let policy = &mut policies[usize::from(value["force"].as_bool().unwrap())];
            let now = start + Duration::from_millis(value["ms"].as_u64().unwrap());
            match op {
                "start" => policy.reset(Some(now)),
                "stop" => policy.reset(None),
                "direct" => policy.observe_direct(now),
                "send" => {
                    let outcome = policy.observe_send(now);
                    assert_eq!(outcome.relay, value["relay"], "{line}");
                    assert_eq!(outcome.connect, value["connect"], "{line}");
                }
                _ => panic!("unexpected event {line}"),
            }
            assert_eq!(policy.relay_required(now), value["required"], "{line}");
            assert_eq!(policy.force(), value["force"], "{line}");
        } else if let Some(input) = value["encode"].as_str() {
            let packet = vec![0xa5; value["size"].as_u64().unwrap() as usize];
            match encode_packet(input.parse().unwrap(), &packet) {
                Ok(encoded) => assert_eq!(encoded, blob(&value["wire"]), "{line}"),
                Err(err) => assert_eq!(err.to_string(), value["error"], "{line}"),
            }
        } else if value["read"].is_array() {
            let data = blob(&value["read"]);
            let mut reader = &data[..];
            match read_record(&mut reader).await {
                Err(err) => assert_eq!(err.to_string(), value["error"], "{line}"),
                Ok(Record::Hello) => assert_eq!(value["hello"], true, "{line}"),
                Ok(Record::Packet { remote, packet }) => {
                    assert_eq!(
                        remote.map(|v| v.to_string()),
                        value["remote"].as_str().map(String::from),
                        "{line}"
                    );
                    assert_eq!(packet, blob(&value["packet"]), "{line}");
                }
            }
            assert_eq!(reader.len(), value["left"], "{line}");
        } else {
            assert_eq!(hello_record().as_slice(), blob(&value["hello"]), "{line}");
        }
    }
}

#[tokio::test]
async fn fragmented_stream_round_trip_and_short_writes() {
    let (mut tx, mut rx) = tokio::io::duplex(1);
    let addr = "127.0.0.1:9993".parse().unwrap();
    let packet = encode_packet(addr, b"split packet").unwrap();
    let mut data = hello_record().to_vec();
    data.extend_from_slice(&packet);
    let (sent, received) = tokio::join!(write_record(&mut tx, &data), async {
        assert_eq!(read_record(&mut rx).await.unwrap(), Record::Hello);
        read_record(&mut rx).await.unwrap()
    });
    sent.unwrap();
    assert_eq!(
        received,
        Record::Packet {
            remote: Some(addr),
            packet: "split packet".into()
        }
    );

    let mut full = std::io::Cursor::new(vec![0u8; 1].into_boxed_slice());
    assert_eq!(
        write_record(&mut full, &packet)
            .await
            .unwrap_err()
            .to_string(),
        "short write"
    );
    write_record(&mut full, &[]).await.unwrap();
}
