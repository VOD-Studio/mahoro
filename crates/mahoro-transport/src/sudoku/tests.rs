use super::*;
use tokio::io::AsyncReadExt;

const CLIENT_KEY: [u8; 32] = [0x24; 32];
const SERVER_KEY: [u8; 40] = [0x87; 40];
const MESSAGES: [&[u8]; 4] = [b"first", b"---", b"rotated", b"!"];

// Captured from Mihomo 0455d0d28c4526937380505153e65a843d8612e8,
// with KeyUpdateAfterBytes = 8. The third frame starts the next epoch.
const CHACHA_WIRE: &str = concat!(
    "0021ce482b703ad0c03e6eb24e8634d9ca2d5399dc34961088f7670c3bcd74d28a2d8a",
    "001fce482b703ad0c03e6eb24e87b086a52e79fd1d19b5e2ab24784490a3d68ba6",
    "0023ce482b710e21bc880fcd18d530a5aa9437f6328e36db219e5863f4849720ba7e9a2d43",
    "001dce482b710e21bc880fcd18d6af88810f6efad1f9a9e7184372b176e21f",
);
const AES_WIRE: &str = concat!(
    "00212f6e7459e7f759706d8c84ed68ea95a5592e82e98c5d9e96e46a3a39e244c28c74",
    "001f2f6e7459e7f759706d8c84ee186c25f092b05f90703387c0fd1b9ad5656f74",
    "00232f6e745a23ed06d1c5b833ef4d484482372bf0b743523cb8b239d4aeb320c9a5694711",
    "001d2f6e745a23ed06d1c5b833f00e01dc77929d5b89d95cff82de138815fa",
);

fn frames(mut wire: &[u8]) -> impl Iterator<Item = &[u8]> {
    std::iter::from_fn(move || {
        if wire.is_empty() {
            return None;
        }
        let len = usize::from(u16::from_be_bytes([wire[0], wire[1]]));
        let frame;
        (frame, wire) = wire.split_at(2 + len);
        Some(frame)
    })
}

#[tokio::test]
async fn reads_both_pinned_ciphers_across_epoch_change_one_byte_at_a_time() {
    for (method, captured) in [("", CHACHA_WIRE), ("aes-128-gcm", AES_WIRE)] {
        let wire = hex::decode(captured).unwrap();
        let mut reader =
            RecordStream::new(wire.as_slice(), method, &SERVER_KEY, &CLIENT_KEY).unwrap();
        for &byte in b"first---rotated!" {
            assert_eq!(reader.read_u8().await.unwrap(), byte);
        }
        assert_eq!(reader.read(&mut [0; 1]).await.unwrap(), 0);
        assert!(reader.encrypted.unwrap().buffers.incoming.is_none());
    }
}

#[tokio::test]
async fn writes_the_pinned_ciphertext_and_rotates_after_a_complete_record() {
    for (method, captured) in [
        ("chacha20-poly1305", CHACHA_WIRE),
        ("aes-128-gcm", AES_WIRE),
    ] {
        let wire = hex::decode(captured).unwrap();
        let mut writer = RecordStream::new(Vec::new(), method, &CLIENT_KEY, &SERVER_KEY).unwrap();
        let send = &mut writer.encrypted.as_mut().unwrap().send;
        assert_ne!(send.next.epoch, 0);
        assert_ne!(send.next.seq, 0);
        send.update_bytes = 8;
        for (index, (record, message)) in frames(&wire).zip(MESSAGES).enumerate() {
            let expected = Position::from_header(record[2..][..HEADER_LEN].try_into().unwrap());
            let send = &mut writer.encrypted.as_mut().unwrap().send;
            if index == 0 {
                send.next = expected;
            }
            assert_eq!(send.next.epoch, expected.epoch);
            if index == 2 {
                assert_ne!(send.next.seq, 0);
                assert_ne!(send.next.seq, u64::MAX);
                send.next.seq = expected.seq;
            }
            assert_eq!(send.next.seq, expected.seq);
            writer.write_all(message).await.unwrap();
        }
        writer.flush().await.unwrap();
        assert_eq!(writer.inner, wire);
    }
}

#[test]
fn receive_position_advances_only_after_authentication() {
    let wire = hex::decode(AES_WIRE).unwrap();
    let body: Vec<_> = frames(&wire).map(|frame| &frame[2..]).collect();
    let mut recv = RecvRecords {
        key: DirectionKey::new(Method::Aes128Gcm, &CLIENT_KEY, "recv").unwrap(),
        next: None,
    };
    let mut bad_tag = body[0].to_vec();
    *bad_tag.last_mut().unwrap() ^= 1;
    assert!(
        recv.open(&mut bad_tag)
            .unwrap_err()
            .to_string()
            .starts_with("decryption failed")
    );
    assert!(recv.next.is_none());
    recv.open(&mut body[0].to_vec()).unwrap();
    assert!(
        recv.open(&mut body[0].to_vec())
            .unwrap_err()
            .to_string()
            .starts_with("out of order")
    );
    let next = recv.next.unwrap();
    let mut jump = Position {
        epoch: next.epoch + 9,
        seq: 0,
    }
    .header();
    assert!(
        recv.open(&mut jump)
            .unwrap_err()
            .to_string()
            .starts_with("epoch jump too large")
    );
    let mut bad_next = body[1].to_vec();
    *bad_next.last_mut().unwrap() ^= 1;
    assert!(recv.open(&mut bad_next).is_err());
    for record in &body[1..] {
        recv.open(&mut record.to_vec()).unwrap();
    }
    assert!(
        recv.open(&mut body[1].to_vec())
            .unwrap_err()
            .to_string()
            .starts_with("replayed epoch")
    );
}

#[tokio::test]
async fn large_records_and_rekey_work_over_partial_io() {
    let (left, right) = tokio::io::duplex(113);
    let mut left = RecordStream::new(left, "aes-128-gcm", &CLIENT_KEY, &SERVER_KEY).unwrap();
    let mut right = RecordStream::new(right, "aes-128-gcm", &SERVER_KEY, &CLIENT_KEY).unwrap();
    let data = vec![0xa5; 2 * MAX_PLAINTEXT + 1];
    let mut output = vec![0; data.len()];
    tokio::try_join!(
        async {
            left.write_all(&data).await?;
            left.flush().await
        },
        async { right.read_exact(&mut output).await.map(|_| ()) },
    )
    .unwrap();
    assert_eq!(output, data);
    assert!(left.rekey(b"too short", &CLIENT_KEY).await.is_err());
    right.rekey(&CLIENT_KEY, &SERVER_KEY).await.unwrap();
    left.rekey(&SERVER_KEY, &CLIENT_KEY).await.unwrap();
    tokio::try_join!(
        async {
            right.write_all(b"session keys").await?;
            right.shutdown().await
        },
        async {
            output.clear();
            left.read_to_end(&mut output).await.map(|_| ())
        },
    )
    .unwrap();
    assert_eq!(output, b"session keys");
}

#[tokio::test]
async fn none_passes_through_and_ignores_base_keys() {
    let mut writer = RecordStream::new(Vec::new(), "none", &[], &[]).unwrap();
    writer.write_all(b"cleartext").await.unwrap();
    writer.rekey(&[], b"unused").await.unwrap();
    writer.shutdown().await.unwrap();
    assert_eq!(writer.inner, b"cleartext");
    let mut reader = RecordStream::new(writer.inner.as_slice(), "none", &[], &[]).unwrap();
    let mut data = Vec::new();
    reader.read_to_end(&mut data).await.unwrap();
    assert_eq!(data, b"cleartext");
}

#[tokio::test]
async fn distinguishes_truncated_records_from_clean_eof() {
    let wire = hex::decode(CHACHA_WIRE).unwrap();
    for length in [1, 2, 11] {
        let mut reader = RecordStream::new(&wire[..length], "", &SERVER_KEY, &CLIENT_KEY).unwrap();
        let error = reader.read_u8().await.unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::UnexpectedEof);
    }
    let mut reader = RecordStream::new(&[0, 11][..], "", &SERVER_KEY, &CLIENT_KEY).unwrap();
    assert_eq!(
        reader.read_u8().await.unwrap_err().kind(),
        io::ErrorKind::InvalidData
    );
}
