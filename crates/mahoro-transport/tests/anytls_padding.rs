use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};

use mahoro_transport::anytls::{DEFAULT_PADDING_SCHEME, PaddingScheme, read_authentication};
use tokio::io::{AsyncReadExt, AsyncWrite, AsyncWriteExt, duplex};

const REFERENCE: &str = include_str!("../../../rust/app-cases/fixtures/anytls-padding-vectors.txt");

#[derive(Default)]
struct Records {
    pending: Vec<u8>,
    flushed: Vec<Vec<u8>>,
}

impl AsyncWrite for Records {
    fn poll_write(
        mut self: Pin<&mut Self>,
        _: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        let count = data.len().min(3);
        self.pending.extend_from_slice(&data[..count]);
        Poll::Ready(Ok(count))
    }

    fn poll_flush(mut self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        let record = std::mem::take(&mut self.pending);
        self.flushed.push(record);
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.poll_flush(cx)
    }
}

fn field(encoded: &str) -> Vec<u8> {
    hex::decode(encoded.strip_prefix('x').unwrap()).unwrap()
}

#[tokio::test]
async fn reference_authentication_and_session_records() {
    for case in REFERENCE.lines() {
        let parts: Vec<_> = case.split_whitespace().collect();
        match parts.as_slice() {
            ["invalid", _, raw] => {
                assert!(PaddingScheme::parse(&field(raw)).is_err(), "{case}");
            }
            ["auth", name, raw, stop, digest, password, expected] => {
                let raw = field(raw);
                let scheme = PaddingScheme::parse(&raw).unwrap();
                if *name == "default" {
                    assert_eq!(raw, DEFAULT_PADDING_SCHEME);
                }
                assert_eq!(scheme.raw(), raw, "{case}");
                assert_eq!(scheme.stop(), stop.parse::<u32>().unwrap(), "{case}");
                assert_eq!(scheme.digest(), *digest, "{case}");
                let actual = scheme.authentication(&field(password)).unwrap();
                assert_eq!(actual, field(expected), "{case}");

                let (mut writer, mut reader) = duplex(5);
                tokio::join!(
                    async {
                        writer.write_all(&actual).await.unwrap();
                        writer.write_all(b"\x04\x00").await.unwrap();
                    },
                    async {
                        let digest = read_authentication(&mut reader, |digest| Some(*digest))
                            .await
                            .unwrap();
                        assert_eq!(digest, actual[..32], "{case}");
                        let mut next = [0; 2];
                        reader.read_exact(&mut next).await.unwrap();
                        assert_eq!(next, [4, 0], "{case}");
                    }
                );
            }
            ["record", _, raw, packet, payload, expected] => {
                let scheme = PaddingScheme::parse(&field(raw)).unwrap();
                let expected: Vec<_> = expected.split(',').map(field).collect();
                let mut wire = Records::default();
                scheme
                    .write_record(&mut wire, packet.parse().unwrap(), &field(payload))
                    .await
                    .unwrap();
                assert_eq!(wire.flushed, expected, "{case}");
            }
            _ => panic!("invalid recorded AnyTLS test vector: {case}"),
        }
    }
}

#[tokio::test]
async fn randomized_sizes_stay_below_the_upper_bound() {
    let scheme = PaddingScheme::parse(b"stop=2\n0=12-8\n1=22-18").unwrap();
    for _ in 0..128 {
        let auth = scheme.authentication(b"password").unwrap();
        assert!((8..12).contains(&(auth.len() - 34)));
        let mut wire = Records::default();
        scheme.write_record(&mut wire, 1, b"data").await.unwrap();
        let [record] = wire.flushed.as_slice() else {
            panic!("one padded record expected");
        };
        assert!((18..22).contains(&record.len()));
    }
}

#[tokio::test]
async fn rejects_truncated_authentication_and_unrepresentable_padding() {
    let mut truncated = [0; 36];
    truncated[33] = 3;
    let mut rejected = truncated.as_slice();
    let err = read_authentication(&mut rejected, |_| None::<()>)
        .await
        .unwrap_err();
    assert_eq!(err.kind(), io::ErrorKind::PermissionDenied);
    assert_eq!(rejected, &[0; 2]);
    let err = read_authentication(&mut truncated.as_slice(), |_| Some(()))
        .await
        .unwrap_err();
    assert_eq!(err.kind(), io::ErrorKind::UnexpectedEof);

    let oversized = PaddingScheme::parse(b"stop=2\n0=65536-65536\n1=65536-65536").unwrap();
    assert!(oversized.authentication(b"password").is_err());
    let mut wire = Records::default();
    assert!(oversized.write_record(&mut wire, 1, b"").await.is_err());
    assert!(wire.flushed.is_empty());
}
