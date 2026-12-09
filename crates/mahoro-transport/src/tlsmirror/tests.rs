use std::io;
use std::time::Duration;

use tokio::io::AsyncWriteExt;

use super::*;

const WIRE: &str = include_str!("../../../../rust/app-cases/fixtures/tlsmirror-wire-vectors.txt");

fn fixture_keys() -> HandshakeKeys {
    HandshakeKeys::new(
        &std::array::from_fn(|index| index as u8),
        &std::array::from_fn(|index| (index + 32) as u8),
        &std::array::from_fn(|index| (index + 64) as u8),
    )
}

fn hex(value: &str) -> Vec<u8> {
    hex::decode(value).unwrap()
}

#[test]
fn generates_distinct_padded_primary_keys() {
    let first = generate_primary_key();
    let second = generate_primary_key();
    for key in [&first, &second] {
        assert_eq!(key.len(), 44);
        assert!(key.ends_with('='));
    }
    assert_ne!(
        decode_primary_key(&first).unwrap(),
        decode_primary_key(&second).unwrap()
    );
}

async fn read_wire(bytes: &[u8]) -> Record {
    let mut input = bytes;
    let record = RecordReader::default()
        .read(&mut input)
        .await
        .unwrap()
        .unwrap();
    assert!(input.is_empty());
    record
}

#[tokio::test]
async fn encrypted_records_and_watermarks_match_pinned_go() {
    let keys = fixture_keys();
    let lines: Vec<_> = WIRE
        .lines()
        .filter(|line| line.starts_with("record|"))
        .collect();
    assert_eq!(lines.len(), 128);
    for group in lines.as_chunks::<8>().0 {
        let first: Vec<_> = group[0].split('|').collect();
        let direction = match first[1] {
            "false" => Direction::ClientToServer,
            "true" => Direction::ServerToClient,
            value => panic!("unexpected direction {value}"),
        };
        let options = RecordOptions {
            explicit_nonce: first[2].parse().unwrap(),
            padding: first[3].parse().unwrap(),
            sequence_watermark: first[4].parse().unwrap(),
        };
        let mut sender = keys.sender(direction, [3, 3], options);
        let mut receiver = keys.receiver(direction, options);
        for line in group {
            let fields: Vec<_> = line.split('|').collect();
            assert_eq!(fields[..5], first[..5], "{line}");
            let kind: u8 = fields[5].parse().unwrap();
            let original = hex(fields[6]);
            let expected = hex(fields[7]);
            let mut incoming = read_wire(&expected).await;
            let outgoing = if kind == 0 {
                assert_eq!(
                    receiver.open(&mut incoming).unwrap(),
                    OpenedRecord::Data(original.clone()),
                    "{line}"
                );
                sender.seal(&original).unwrap()
            } else {
                assert_eq!(
                    receiver.open(&mut incoming).unwrap(),
                    OpenedRecord::Forward,
                    "{line}"
                );
                assert_eq!(incoming.as_bytes(), original, "{line}");
                let mut record = read_wire(&original).await;
                sender.forward(&mut record).unwrap();
                record
            };
            assert_eq!(outgoing.as_bytes(), expected, "{line}");
        }
    }
}

#[test]
fn padding_matches_go_and_authentication_failure_keeps_the_nonce() {
    let keys = fixture_keys();
    let options = RecordOptions {
        padding: true,
        ..RecordOptions::default()
    };
    for line in WIRE.lines().filter(|line| line.starts_with("padding|")) {
        let fields: Vec<_> = line.split('|').collect();
        let mut receiver = keys.receiver(Direction::ClientToServer, options);
        let ciphertext = hex(fields[2]);
        let mut corrupted = ciphertext.clone();
        corrupted[0] ^= 1;
        let mut cover = Record::new(APPLICATION_DATA, [3, 3], &corrupted).unwrap();
        assert_eq!(receiver.open(&mut cover).unwrap(), OpenedRecord::Forward);
        assert_eq!(cover.payload(), corrupted);
        let mut incoming = Record::new(APPLICATION_DATA, [3, 3], &ciphertext).unwrap();
        let expected = if fields[4] == "true" {
            OpenedRecord::Data(hex(fields[5]))
        } else {
            OpenedRecord::Discard
        };
        assert_eq!(receiver.open(&mut incoming).unwrap(), expected, "{line}");
        let mut next = Record::new(APPLICATION_DATA, [3, 3], &hex(fields[3])).unwrap();
        assert_eq!(
            receiver.open(&mut next).unwrap(),
            OpenedRecord::Data(b"following".to_vec()),
            "{line}"
        );
    }
}

#[tokio::test]
async fn key_and_record_parsers_match_pinned_go() {
    let mut cases = 0;
    for line in WIRE.lines() {
        let fields: Vec<_> = line.split('|').collect();
        match fields.as_slice() {
            ["primary", input, expected, error] => {
                let input = String::from_utf8(hex(input)).unwrap();
                match decode_primary_key(&input) {
                    Ok(key) => {
                        assert!(error.is_empty(), "{line}");
                        assert_eq!(key.as_slice(), hex(expected), "{line}");
                    }
                    Err(rejected) => assert_eq!(rejected.to_string(), *error, "{line}"),
                }
            }
            ["read", input, expected, error] => {
                let input = hex(input);
                let mut reader = RecordReader::default();
                match reader.read(&mut input.as_slice()).await {
                    Ok(Some(record)) => {
                        assert!(error.is_empty(), "{line}");
                        assert_eq!(record.as_bytes(), hex(expected), "{line}");
                    }
                    Ok(None) => {
                        assert_eq!(*error, "EOF", "{line}");
                        assert_eq!(reader.take_partial(), hex(expected), "{line}");
                    }
                    Err(rejected) => {
                        if *error == "unexpected EOF" {
                            assert_eq!(rejected.kind(), io::ErrorKind::UnexpectedEof, "{line}");
                        } else {
                            assert_eq!(rejected.to_string(), *error, "{line}");
                        }
                        assert_eq!(reader.take_partial(), hex(expected), "{line}");
                    }
                }
            }
            ["peek", input, need, used, expected, error] => {
                match peek_first_handshake(&hex(input)) {
                    Ok(HandshakePrefix::Need(count)) => {
                        assert!(error.is_empty(), "{line}");
                        assert_eq!(count, need.parse::<usize>().unwrap(), "{line}");
                    }
                    Ok(HandshakePrefix::Complete(record)) => {
                        assert!(error.is_empty(), "{line}");
                        assert_eq!(
                            record.as_bytes().len(),
                            used.parse::<usize>().unwrap(),
                            "{line}"
                        );
                        assert_eq!(record.as_bytes(), hex(expected), "{line}");
                    }
                    Err(rejected) => assert_eq!(rejected.to_string(), *error, "{line}"),
                }
            }
            ["client", input, random, error] => match client_random(&hex(input)) {
                Ok(value) => {
                    assert!(error.is_empty(), "{line}");
                    assert_eq!(value.as_slice(), hex(random), "{line}");
                }
                Err(rejected) => assert_eq!(rejected.to_string(), *error, "{line}"),
            },
            ["server", input, random, suite, error] => match server_hello(&hex(input)) {
                Ok((value, cipher)) => {
                    assert!(error.is_empty(), "{line}");
                    assert_eq!(value.as_slice(), hex(random), "{line}");
                    assert_eq!(cipher, suite.parse::<u16>().unwrap(), "{line}");
                }
                Err(rejected) => assert_eq!(rejected.to_string(), *error, "{line}"),
            },
            _ => continue,
        }
        cases += 1;
    }
    assert_eq!(cases, 36);
}

#[tokio::test]
async fn cancelling_a_record_read_keeps_partial_payload() {
    let expected = Record::new(HANDSHAKE, [3, 3], b"fragment").unwrap();
    let (input, mut output) = tokio::io::duplex(128);
    let mut input = input;
    let mut reader = RecordReader::default();
    let (prefix, suffix) = expected.as_bytes().split_at(7);
    output.write_all(prefix).await.unwrap();
    let cancelled = tokio::time::timeout(Duration::from_millis(10), reader.read(&mut input)).await;
    assert!(cancelled.is_err());
    output.write_all(suffix).await.unwrap();
    assert_eq!(reader.read(&mut input).await.unwrap(), Some(expected));
}

#[test]
fn enforces_tls_payload_limits_with_padding_and_explicit_nonce() {
    let keys = fixture_keys();
    let options = RecordOptions {
        explicit_nonce: true,
        padding: true,
        ..RecordOptions::default()
    };
    let mut sender = keys.sender(Direction::ServerToClient, [0, 0], options);
    let mut receiver = keys.receiver(Direction::ServerToClient, options);
    let largest = vec![0x42; sender.max_plaintext()];
    assert!(sender.seal(&vec![0; largest.len() + 1]).is_err());
    let mut record = sender.seal(&largest).unwrap();
    assert_eq!(record.payload().len(), MAX_RECORD_PAYLOAD);
    assert_eq!(record.version(), [3, 3]);
    assert!(has_zero_explicit_nonce(&[0; 8]));
    assert!(!has_zero_explicit_nonce(record.payload()));
    assert!(!has_zero_explicit_nonce(&[0; 7]));
    assert_eq!(
        receiver.open(&mut record).unwrap(),
        OpenedRecord::Data(largest)
    );
}
