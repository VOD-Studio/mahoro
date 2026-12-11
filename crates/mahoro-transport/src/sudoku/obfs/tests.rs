use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};
use std::time::Duration;

use sha2::{Digest, Sha256};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWriteExt, ReadBuf, duplex};

use super::{Encoder, Kind, MAX_WRITE_INPUT, ObfsStream, Table};

const SEED: u64 = 0x123456789abcde;
const PADDING: [(i32, i32); 3] = [(0, 0), (5, 90), (100, 100)];

type WireCase = (
    &'static str,
    &'static str,
    &'static str,
    bool,
    [(usize, &'static str); 6],
);

// Captured from pinned Go with the same fixed internal Sudoku RNG seed. Each
// pair is (wire length, SHA-256), alternating pure and packed for every padding case.
const REFERENCE: [WireCase; 6] = [
    (
        "seed",
        "",
        "",
        false,
        [
            (
                164,
                "cc04d135c054e081c73de8355ed6c2341f94a72f4e5af215c3de67a916d13409",
            ),
            (
                73,
                "dfe08ff903ff30940ef9f20a0ab1b4994a4b9f508126c3d42b52b3f7451d6633",
            ),
            (
                208,
                "a87eb36ff54871829b28233e8967322372bac78cca3dd5f2cb0a5d7fc01fe739",
            ),
            (
                81,
                "831f6dfdb99a8a1a926b560a7d184ec1df2206b8f6ff36429d5e237c1c062adf",
            ),
            (
                371,
                "01757d2eb40b0dff7f82b996ecf5df4ee846e1d26dfca7d59b18c4817d811991",
            ),
            (
                131,
                "4c0278ae9c6243b2e554b2189e9ab91dcc5ac9ffaf3f5f36ab4074adf4658be1",
            ),
        ],
    ),
    (
        "seed",
        "prefer_ASCII",
        "ignored",
        false,
        [
            (
                164,
                "e61dcaca8e007f77f697ad4726f06f3bb2b599c93e8e6ff59849eb931226c8f7",
            ),
            (
                73,
                "d485bd64f3a1a215a4e37166c94c212410e0c455f697698e7b207909937e2d79",
            ),
            (
                208,
                "be28448eeb518d0fe856b9342850053c781093fcec5d9b0533984623179200e3",
            ),
            (
                81,
                "9bdeb7c8ca101e3bca1038940543aa652e47067901c7dfde552ba75e0cbc4c91",
            ),
            (
                371,
                "ada32db036bc1edd60f430d80857ff87d8d723abb49aa43bb37b99ba0de27314",
            ),
            (
                131,
                "ec9039d28240ef28549211d5ec61a92b87c6e04299a8dfab79e4c7354bdd027b",
            ),
        ],
    ),
    (
        "真实密钥",
        "up_ascii_down_entropy",
        " XpX VV pVV ",
        false,
        [
            (
                164,
                "8fd384b5f0e67bd20e1dbb6270f5e7325867e3224f412667ad6ea12cf788d36d",
            ),
            (
                73,
                "d485bd64f3a1a215a4e37166c94c212410e0c455f697698e7b207909937e2d79",
            ),
            (
                208,
                "0e39a70ccfba6b18d2345c0fb3ff39de505c426861e08a7acfbc4c7ef38dc9fc",
            ),
            (
                81,
                "9bdeb7c8ca101e3bca1038940543aa652e47067901c7dfde552ba75e0cbc4c91",
            ),
            (
                371,
                "6c71776377384b3f111e95d372d7fbf88639ab408edb201f5dbbece39cb67b32",
            ),
            (
                131,
                "ec9039d28240ef28549211d5ec61a92b87c6e04299a8dfab79e4c7354bdd027b",
            ),
        ],
    ),
    (
        "真实密钥",
        "up_ascii_down_entropy",
        " XpX VV pVV ",
        true,
        [
            (
                164,
                "954e0053b35af9da58929327878f49000891425d15e3fb1933136b9b5fe26701",
            ),
            (
                73,
                "f309cded41435fcc9b1c5ee398aea9efb78239efd1d2a5797ddf0b88edeaa312",
            ),
            (
                208,
                "6fa2782622f82d28a256aadc5576a83f3e93ffa429e5adf7ff61cd31a82aaac6",
            ),
            (
                81,
                "a819c4a4c633e4f51a4c8a8f4c19b7f82312a62e0ab5d2b41a4065783d22ee1a",
            ),
            (
                371,
                "08b23cc80a20bdaeec31978d744306174399ed2efb57e28b2f679edac6c47239",
            ),
            (
                131,
                "bfaa962e30bae7c707edd26855ebe21ae88c63f9c523136eba6544d8a11aaf1a",
            ),
        ],
    ),
    (
        "another key",
        "up_entropy_down_ascii",
        "vxpvxvvp",
        false,
        [
            (
                164,
                "363d7a7033429515068a682c2154be56310f726dc40fcf5b88033f013321e826",
            ),
            (
                73,
                "e03accf64233f6bda3b9d4d10bdae2565e43e95d22b1c38f6e39abaf35c14fb6",
            ),
            (
                208,
                "d2ac7e977201594295c2b5e9801d434dbda55f5d638f83d569494e9e0f006d5a",
            ),
            (
                81,
                "74e490f1e0db1405bd97278b0c77e799a69a13d3edf48a5fd573db301fb5723e",
            ),
            (
                371,
                "e0dbacfea6418e85b68d0bbfdf5313ca197146e9e8c163be41f49bee1dc9c00a",
            ),
            (
                131,
                "530712f5d5847aa625ede0a39e86c6037044e29b21585070b9e564a5551dc801",
            ),
        ],
    ),
    (
        "another key",
        "up_entropy_down_ascii",
        "vxpvxvvp",
        true,
        [
            (
                164,
                "e20b5bd35e62c20f0f2af077f5bdd245f67703fb5d1319c6c6246a6933cf4f0c",
            ),
            (
                73,
                "d485bd64f3a1a215a4e37166c94c212410e0c455f697698e7b207909937e2d79",
            ),
            (
                208,
                "34aec707c2900fd0ec04348b8d1fa2168cc5fa0fbc210d4c63fe98142ffdb788",
            ),
            (
                81,
                "9bdeb7c8ca101e3bca1038940543aa652e47067901c7dfde552ba75e0cbc4c91",
            ),
            (
                371,
                "e6266efc6de2a0d3fc8e1781a4d35bad5c9d781df48609137192cb353962ebc4",
            ),
            (
                131,
                "ec9039d28240ef28549211d5ec61a92b87c6e04299a8dfab79e4c7354bdd027b",
            ),
        ],
    ),
];

fn payload(length: usize) -> Vec<u8> {
    (0..length)
        .map(|index| (index as u8).wrapping_mul(43).wrapping_add(7))
        .collect()
}

fn kind(pure: bool) -> Kind {
    if pure { Kind::Pure } else { Kind::Packed }
}

async fn encode(table: &Table, pure: bool, pad: (i32, i32), writes: &[&[u8]]) -> Vec<u8> {
    let (min, max) = pad;
    let mut writer = ObfsStream::server(
        Vec::new(),
        table.opposite_direction(),
        min,
        max,
        pure,
        false,
    );
    writer.writer.encoder = Encoder::seeded(kind(pure), table.layout(), min, max, SEED);
    for data in writes {
        writer.write_all(data).await.unwrap();
    }
    writer.shutdown().await.unwrap();
    writer.into_inner()
}

async fn decode(table: &Table, pure: bool, wire: &[u8], chunk_size: usize) -> Vec<u8> {
    let src = Fragmented {
        bytes: wire,
        chunk_size,
    };
    let mut reader = if pure {
        ObfsStream::server(src, table.clone(), 0, 0, true, false)
    } else {
        ObfsStream::client(src, table.opposite_direction(), 0, 0, false)
    };
    let mut plain = Vec::new();
    let mut out = [0; 17];
    loop {
        let read = reader.read(&mut out).await.unwrap();
        if read == 0 {
            return plain;
        }
        plain.extend_from_slice(&out[..read]);
    }
}

#[tokio::test]
async fn pure_and_packed_wire_matches_go_in_all_table_modes() {
    let data = payload(41);
    for (key, mode, pattern, down, outputs) in REFERENCE {
        let table = Table::new(key, mode, pattern).unwrap();
        let table = if down {
            table.opposite_direction()
        } else {
            table
        };
        for ((pad, pure), (len, digest)) in PADDING
            .into_iter()
            .flat_map(|pad| [(pad, true), (pad, false)])
            .zip(outputs)
        {
            let wire = encode(&table, pure, pad, &[&data[..3], &data[3..]]).await;
            assert_eq!(
                wire.len(),
                len,
                "{mode}, {pattern}, {down}, {pad:?}, {pure}"
            );
            assert_eq!(
                hex::encode(Sha256::digest(&wire)),
                digest,
                "{mode}, {pattern}, {down}, {pad:?}, {pure}"
            );
            assert_eq!(decode(&table, pure, &wire, 1).await, data);
            assert_eq!(decode(&table, pure, &wire, 29).await, data);
        }
    }
}

#[tokio::test]
async fn a_maximum_record_keeps_go_wire_across_internal_batches() {
    let data = payload(MAX_WRITE_INPUT);
    let table = Table::new("seed", "prefer_entropy", "").unwrap();
    for (pure, len, digest) in [
        (
            true,
            342044,
            "66988916209bea038a3ef19082bcaceeee3513115dca1c22e159534526bed2ac",
        ),
        (
            false,
            108687,
            "8c7bf59bf0a7cccb672f9d8ea419ddb6acbe7c833ceede70a26a604b340b71dd",
        ),
    ] {
        let wire = encode(&table, pure, (5, 90), &[&data]).await;
        assert_eq!(wire.len(), len);
        assert_eq!(hex::encode(Sha256::digest(&wire)), digest);
        assert_eq!(decode(&table, pure, &wire, 1024).await, data);
    }
}

#[tokio::test]
async fn probe_captures_each_raw_byte_and_preserves_unread_bytes() {
    let table = Table::new("seed", "", "").unwrap();
    let data = payload(1500);
    let wire = encode(&table, true, (100, 100), &[&data]).await;
    let mut reader = ObfsStream::server(wire.as_slice(), table, 0, 0, true, true);
    let mut decoded = [0; 120];
    reader.read_exact(&mut decoded).await.unwrap();
    assert_eq!(decoded, data[..120]);
    let raw_read = wire.len() - reader.inner.len();
    assert_eq!(reader.buffered_and_recorded(), wire[..raw_read]);
    reader.stop_recording();
    assert_eq!(reader.buffered_and_recorded(), reader.reader.pending());
    let mut tail = Vec::new();
    reader.read_to_end(&mut tail).await.unwrap();
    assert_eq!(tail, data[120..]);
    assert!(reader.buffered_and_recorded().is_empty());
    assert!(reader.reader.large.is_none());
}

#[tokio::test]
async fn ascii_alias_is_a_packed_value_and_a_pure_map_miss() {
    let table = Table::new("seed", "prefer_ascii", "").unwrap();
    let bad_wire = [0x7f; 4];
    let mut reader = ObfsStream::server(bad_wire.as_slice(), table.clone(), 0, 0, false, true);
    let error = reader.read_u8().await.unwrap_err();
    assert_eq!(error.to_string(), "INVALID_SUDOKU_MAP_MISS");
    assert_eq!(reader.buffered_and_recorded(), bad_wire);
    assert_eq!(decode(&table, false, &bad_wire, 1).await, [255; 3]);
}

#[tokio::test]
async fn directional_table_hint_switch_and_half_close_over_partial_io() {
    let first = Table::new("seed", "up_ascii_down_entropy", "xpxvvpvv").unwrap();
    let chosen = Table::new("seed", "up_ascii_down_entropy", "vxpvxvvp").unwrap();
    let data = payload(MAX_WRITE_INPUT + 17);
    for pure in [false, true] {
        let (left, right) = duplex(37);
        let mut client = ObfsStream::client(left, chosen.clone(), 5, 50, pure);
        let mut server = ObfsStream::server(right, first.clone(), 5, 50, pure, true);

        tokio::time::timeout(Duration::from_secs(5), async {
            tokio::try_join!(
                async {
                    client.write_all(&data).await?;
                    client.shutdown().await?;
                    let mut sent = Vec::new();
                    client.read_to_end(&mut sent).await?;
                    assert_eq!(sent, data);
                    Ok::<_, io::Error>(())
                },
                async {
                    let mut received = Vec::new();
                    server.read_to_end(&mut received).await?;
                    assert_eq!(received, data);
                    server.replace_server_table(chosen.clone(), 5, 50, pure)?;
                    server.stop_recording();
                    server.write_all(&received).await?;
                    server.shutdown().await
                }
            )
        })
        .await
        .unwrap()
        .unwrap();
    }
}

struct Fragmented<'a> {
    bytes: &'a [u8],
    chunk_size: usize,
}

impl AsyncRead for Fragmented<'_> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        out: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let n = self.bytes.len().min(out.remaining()).min(self.chunk_size);
        let (head, tail) = self.bytes.split_at(n);
        self.bytes = tail;
        out.put_slice(head);
        Poll::Ready(Ok(()))
    }
}
