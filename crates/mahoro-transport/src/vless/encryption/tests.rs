use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};

use aes::cipher::StreamCipher;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use uuid::Uuid;

use super::kdf::{AeadCipher, XorStream, blake3_derive_key_raw, new_ctr};
use super::{
    ClientInstance, MAX_NONCE, ServerInstance, decode_header, encode_header, gen_mlkem768,
    gen_x25519, parse_client, parse_server,
};
use crate::socks5::SocksAddr;
use crate::vless::vision::VisionStream;
use crate::vless::{CMD_TCP, FLOW_VISION, VlessAddons, read_request_header};

const WIRE_VECTORS: &str =
    include_str!("../../../../../rust/app-cases/fixtures/vless-encryption-wire-vectors.txt");

#[tokio::test]
async fn matches_all_pinned_go_wire_and_parser_vectors() {
    let mut kdf_count = 0usize;
    let mut ctr_count = 0usize;
    let mut aead_count = 0usize;
    let mut hdr_count = 0usize;
    let mut xor_count = 0usize;
    let mut key_count = 0usize;
    let mut client_count = 0usize;
    let mut server_count = 0usize;

    let aead_ctx = [
        0x80, 0x81, 0xff, 0xfe, 0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa,
        0xbb,
    ];
    let aead_key: Vec<u8> = (0u8..96).map(|i| 255 - i).collect();
    let ctr_key = [0xab, 0xcd, 0xef, 0x01].repeat(24);

    for line in WIRE_VECTORS.lines().filter(|l| !l.trim().is_empty()) {
        let parts: Vec<&str> = line.split('|').collect();
        match parts[0] {
            "KDF" => {
                let ctx_len: usize = parts[1].parse().unwrap();
                let ctx: Vec<u8> = (0..ctx_len)
                    .map(|i| ((i * 73 + 0x80) & 0xff) as u8)
                    .collect();
                let key_mat: Vec<u8> = (0..96).map(|i| ((i * 37 + 0xfe) & 0xff) as u8).collect();
                let out = blake3_derive_key_raw(&ctx, &key_mat);
                assert_eq!(hex::encode(out), parts[2], "KDF mismatch for len={ctx_len}");
                kdf_count += 1;
            }
            "CTR" => {
                let iv: [u8; 16] = hex::decode(parts[1]).unwrap().try_into().unwrap();
                let mut buf = vec![0u8; 96];
                new_ctr(&ctr_key, &iv).apply_keystream(&mut buf);
                assert_eq!(
                    hex::encode(&buf),
                    parts[2],
                    "CTR mismatch for iv={}",
                    parts[1]
                );
                ctr_count += 1;
            }
            "AEAD" => {
                let use_aes = parts[1] == "aes";
                let mut a = AeadCipher::new(&aead_ctx, &aead_key, use_aes);
                let ct1 = a.seal(None, b"hello-1", &[23, 3, 3, 0, 23]).unwrap();
                let ct2 = a.seal(None, b"hello-2", &[]).unwrap();
                let ct_max = a.seal(Some(MAX_NONCE), b"explicit-max", &[]).unwrap();
                let ct3 = a.seal(None, b"hello-3", &[]).unwrap();
                a.nonce = MAX_NONCE;
                let mut hdr = [0u8; 5];
                encode_header(&mut hdr, b"rollover".len() + 16);
                let ct_roll = a.seal(None, b"rollover", &hdr).unwrap();
                let mut hdr_and_data = Vec::with_capacity(5 + ct_roll.len());
                hdr_and_data.extend_from_slice(&hdr);
                hdr_and_data.extend_from_slice(&ct_roll);
                let mut rekeyed = AeadCipher::new(&hdr_and_data, &aead_key, use_aes);
                let ct_after = rekeyed
                    .seal(None, b"after-rekey", &[23, 3, 3, 0, 27])
                    .unwrap();
                assert_eq!(hex::encode(ct1), parts[2]);
                assert_eq!(hex::encode(ct2), parts[3]);
                assert_eq!(hex::encode(ct_max), parts[4]);
                assert_eq!(hex::encode(ct3), parts[5]);
                assert_eq!(hex::encode(hdr_and_data), parts[6]);
                assert_eq!(hex::encode(ct_after), parts[7]);
                aead_count += 1;
            }
            "HDR" => {
                let hdr: [u8; 5] = hex::decode(parts[1]).unwrap().try_into().unwrap();
                let expected_len: usize = parts[2].parse().unwrap();
                let expected_ok: bool = parts[3].parse().unwrap();
                let (len, res) = decode_header(&hdr);
                assert_eq!(len, expected_len, "HDR len mismatch for {}", parts[1]);
                assert_eq!(res.is_ok(), expected_ok, "HDR ok mismatch for {}", parts[1]);
                hdr_count += 1;
            }
            "XOR" => {
                let (c1, mut c2) = tokio::io::duplex(256);
                let iv_out = [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16];
                let iv_in = [16, 15, 14, 13, 12, 11, 10, 9, 8, 7, 6, 5, 4, 3, 2, 1];
                let mut w_conn = XorStream::new(
                    c1,
                    new_ctr(&aead_key, &iv_out),
                    Some(new_ctr(&aead_key, &iv_in)),
                    7,
                    0,
                );
                let mut plain = Vec::new();
                plain.extend_from_slice(b"PREWRIT");
                plain.extend_from_slice(&[23, 3, 3, 0, 18]);
                plain.extend_from_slice(&[0x55; 18]);
                plain.extend_from_slice(&[22, 3, 1, 0, 9]);
                plain.extend_from_slice(&[23, 3, 3, 0, 5]);
                plain.extend_from_slice(b"ABCDE");
                let expected_plain = plain.clone();

                let mut remaining = plain.as_slice();
                for sz in [3, 6, 2, 1, 19, 4, 2, 100] {
                    if remaining.is_empty() {
                        break;
                    }
                    let take = sz.min(remaining.len());
                    w_conn.write_all(&remaining[..take]).await.unwrap();
                    remaining = &remaining[take..];
                }
                w_conn.flush().await.unwrap();
                drop(w_conn);

                let mut wire = Vec::new();
                c2.read_to_end(&mut wire).await.unwrap();
                assert_eq!(hex::encode(&wire), parts[1], "XorStream wire mismatch");

                // Verify reading the wire bytes back through a peer XorStream restores plaintext!
                let (r_raw, mut r_feed) = tokio::io::duplex(256);
                let mut r_conn = XorStream::new(
                    r_raw,
                    new_ctr(&aead_key, &iv_in),
                    Some(new_ctr(&aead_key, &iv_out)),
                    0,
                    7,
                );
                let feed = tokio::spawn(async move {
                    // Drip bytes in tiny uneven chunks to test header boundary reassembly
                    for chunk in wire.chunks(2) {
                        r_feed.write_all(chunk).await.unwrap();
                    }
                });
                let mut recovered = Vec::new();
                r_conn.read_to_end(&mut recovered).await.unwrap();
                feed.await.unwrap();
                assert_eq!(recovered, expected_plain);
                xor_count += 1;
            }
            "X25519" => {
                let (priv_b64, pub_b64, hash_b64) =
                    gen_x25519("AQIDBAUGBwgJCgsMDQ4PEBESExQVFhcYGRobHB0eHyA").unwrap();
                assert_eq!(priv_b64, parts[1]);
                assert_eq!(pub_b64, parts[2]);
                assert_eq!(hash_b64, parts[3]);
                key_count += 1;
            }
            "MLKEM" => {
                let (seed_b64, client_b64, hash_b64) = gen_mlkem768(
                    "AQIDBAUGBwgJCgsMDQ4PEBESExQVFhcYGRobHB0eHyAhIiMkJSYnKCkqKywtLi8wMTIzNDU2Nzg5Ojs8PT4_QA",
                )
                .unwrap();
                assert_eq!(seed_b64, parts[1]);
                assert_eq!(client_b64, parts[2]);
                assert_eq!(hash_b64, parts[3]);
                key_count += 1;
            }
            "CLIENT_NIL" => {
                assert!(parse_client(parts[1]).unwrap().is_none());
                client_count += 1;
            }
            "CLIENT_ERR" => {
                let err = parse_client(parts[1]).unwrap_err();
                assert_eq!(err, parts[2], "client err mismatch for {:?}", parts[1]);
                client_count += 1;
            }
            "CLIENT_OK" => {
                let inst = parse_client(parts[1]).unwrap().unwrap();
                let (xor, sec, relays, lens, gaps) = inst.metadata();
                let expected = format!(
                    "xor={}|sec={}|relays={}|lens={}|gaps={}",
                    xor as u32, sec, relays, lens, gaps
                );
                assert_eq!(expected, parts[2..].join("|"));
                client_count += 1;
            }
            "SERVER_NIL" => {
                assert!(parse_server(parts[1]).unwrap().is_none());
                server_count += 1;
            }
            "SERVER_ERR" => {
                let err = parse_server(parts[1]).unwrap_err();
                assert_eq!(err, parts[2], "server err mismatch for {:?}", parts[1]);
                server_count += 1;
            }
            "SERVER_OK" => {
                let inst = parse_server(parts[1]).unwrap().unwrap();
                let (xor, from, to, relays, lens, gaps) = inst.metadata();
                let expected = format!(
                    "xor={}|from={}|to={}|relays={}|lens={}|gaps={}",
                    xor as u32, from, to, relays, lens, gaps
                );
                assert_eq!(expected, parts[2..].join("|"));
                server_count += 1;
            }
            other => panic!("unexpected vector tag: {other}"),
        }
    }

    assert_eq!(kdf_count, 14);
    assert_eq!(ctr_count, 2);
    assert_eq!(aead_count, 2);
    assert_eq!(hdr_count, 7);
    assert_eq!(xor_count, 1);
    assert_eq!(key_count, 2);
    assert_eq!(client_count, 14);
    assert_eq!(server_count, 13);
}

#[test]
fn raw_blake3_derive_key_matches_std_blake3_for_utf8_contexts() {
    let key = b"some-secret-material-of-arbitrary-length-0123456789";
    for len in [0, 1, 16, 63, 64, 65, 1023, 1024, 1025, 2048, 4096, 8213] {
        let ctx = "A".repeat(len);
        assert_eq!(
            blake3_derive_key_raw(ctx.as_bytes(), key),
            blake3::derive_key(&ctx, key),
            "mismatch at UTF-8 context len={len}"
        );
    }
}

/// Wrapper that limits every read and write to small chunks to stress partial I/O handling.
struct FragmentedIo<IO> {
    inner: IO,
    max_chunk: usize,
}

impl<IO: AsyncRead + Unpin> AsyncRead for FragmentedIo<IO> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        let cap = buf.remaining().min(this.max_chunk);
        let mut sub = ReadBuf::new(buf.initialize_unfilled_to(cap));
        match Pin::new(&mut this.inner).poll_read(cx, &mut sub) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(Err(err)) => Poll::Ready(Err(err)),
            Poll::Ready(Ok(())) => {
                let n = sub.filled().len();
                buf.advance(n);
                Poll::Ready(Ok(()))
            }
        }
    }
}

impl<IO: AsyncWrite + Unpin> AsyncWrite for FragmentedIo<IO> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        let take = buf.len().min(this.max_chunk);
        Pin::new(&mut this.inner).poll_write(cx, &buf[..take])
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_shutdown(cx)
    }
}

async fn run_roundtrip(
    client: &Arc<ClientInstance>,
    server: &Arc<ServerInstance>,
    use_aes: bool,
    fragment: Option<usize>,
    size: usize,
) {
    let (c_io, s_io) = tokio::io::duplex(4096);
    let client = Arc::clone(client);
    let server = Arc::clone(server);
    let payload: Vec<u8> = (0..size).map(|i| ((i * 29 + 7) % 251) as u8).collect();
    let expected = payload.clone();

    let srv_task = tokio::spawn(async move {
        let mut enc = if let Some(max_chunk) = fragment {
            let io = FragmentedIo {
                inner: s_io,
                max_chunk,
            };
            let mut s = server.handshake(io).await.unwrap();
            let mut buf = vec![0u8; size];
            s.read_exact(&mut buf).await.unwrap();
            assert_eq!(buf, expected);
            s.write_all(&buf).await.unwrap();
            s.shutdown().await.unwrap();
            return;
        } else {
            server.handshake(s_io).await.unwrap()
        };
        let mut buf = vec![0u8; size];
        enc.read_exact(&mut buf).await.unwrap();
        assert_eq!(buf, expected);
        enc.write_all(&buf).await.unwrap();
        enc.shutdown().await.unwrap();
    });

    if let Some(max_chunk) = fragment {
        let io = FragmentedIo {
            inner: c_io,
            max_chunk,
        };
        let enc = client.handshake_with_aes(io, use_aes).await.unwrap();
        let write_payload = payload.clone();
        let (mut r, mut w) = tokio::io::split(enc);
        let wt = tokio::spawn(async move {
            w.write_all(&write_payload).await.unwrap();
            w.shutdown().await.unwrap();
        });
        let mut echoed = vec![0u8; size];
        r.read_exact(&mut echoed).await.unwrap();
        wt.await.unwrap();
        assert_eq!(echoed, payload);
    } else {
        let enc = client.handshake_with_aes(c_io, use_aes).await.unwrap();
        let write_payload = payload.clone();
        let (mut r, mut w) = tokio::io::split(enc);
        let wt = tokio::spawn(async move {
            w.write_all(&write_payload).await.unwrap();
            w.shutdown().await.unwrap();
        });
        let mut echoed = vec![0u8; size];
        r.read_exact(&mut echoed).await.unwrap();
        wt.await.unwrap();
        assert_eq!(echoed, payload);
    }
    srv_task.await.unwrap();
}

#[tokio::test]
async fn handshake_and_transfer_across_modes_ciphers_relays_and_0rtt() {
    let (x_priv, x_pub, _) = gen_x25519("").unwrap();
    let (ml_seed, ml_pub, _) = gen_mlkem768("").unwrap();

    let key_configs = [
        (x_priv.clone(), x_pub.clone()),
        (ml_seed.clone(), ml_pub.clone()),
        (format!("{x_priv}.{ml_seed}"), format!("{x_pub}.{ml_pub}")),
        (format!("{ml_seed}.{x_priv}"), format!("{ml_pub}.{x_pub}")),
    ];

    for mode in ["native", "xorpub", "random"] {
        for use_aes in [true, false] {
            for (sk, pk) in &key_configs {
                let server = Arc::new(
                    ServerInstance::parse(&format!(
                        "mlkem768x25519plus.{mode}.600s.100-40-60.{sk}"
                    ))
                    .unwrap()
                    .unwrap(),
                );
                let client = Arc::new(
                    ClientInstance::parse(&format!(
                        "mlkem768x25519plus.{mode}.0rtt.100-40-60.{pk}"
                    ))
                    .unwrap()
                    .unwrap(),
                );
                // 1st connection: 1-RTT (caches 0-RTT ticket)
                run_roundtrip(&client, &server, use_aes, None, 20_000).await;
                // 2nd connection: 0-RTT with small fragmented I/O
                run_roundtrip(&client, &server, use_aes, Some(13), 20_000).await;
            }
        }
    }
}

#[tokio::test]
async fn expired_ticket_invalidates_client_cache_and_recovers_on_next_handshake() {
    let (x_priv, x_pub, _) = gen_x25519("").unwrap();
    for mode in ["native", "random"] {
        let server = Arc::new(
            ServerInstance::parse(&format!(
                "mlkem768x25519plus.{mode}.600s.100-40-50.{x_priv}"
            ))
            .unwrap()
            .unwrap(),
        );
        let client = Arc::new(
            ClientInstance::parse(&format!("mlkem768x25519plus.{mode}.0rtt.100-40-50.{x_pub}"))
                .unwrap()
                .unwrap(),
        );

        // 1-RTT acquires ticket
        run_roundtrip(&client, &server, true, None, 1024).await;
        // Wipe server ticket store (simulating server restart / ticket expiration)
        server.clear_sessions();

        // 0-RTT attempt must fail with "new handshake needed" on client and "expired ticket" on server
        let (c_io, s_io) = tokio::io::duplex(4096);
        let srv_clone = Arc::clone(&server);
        let srv_task = tokio::spawn(async move { srv_clone.handshake(s_io).await });
        let mut c_enc = client.handshake(c_io).await.unwrap();
        c_enc.write_all(b"0rtt-probe").await.unwrap();
        c_enc.flush().await.unwrap();
        let mut buf = [0u8; 32];
        let cli_err = c_enc.read(&mut buf).await.unwrap_err();
        assert!(
            cli_err.to_string().contains("new handshake needed"),
            "unexpected client error: {cli_err}"
        );
        let srv_err = srv_task
            .await
            .unwrap()
            .err()
            .expect("server should reject expired ticket");
        assert!(
            srv_err.to_string().contains("expired ticket"),
            "unexpected server error: {srv_err}"
        );

        // Next connection automatically falls back to 1-RTT and succeeds!
        run_roundtrip(&client, &server, true, None, 1024).await;
    }
}

#[tokio::test]
async fn zero_rtt_replay_is_rejected() {
    let (x_priv, x_pub, _) = gen_x25519("").unwrap();
    let server = Arc::new(
        ServerInstance::parse(&format!(
            "mlkem768x25519plus.native.600s.100-40-50.{x_priv}"
        ))
        .unwrap()
        .unwrap(),
    );
    let client = Arc::new(
        ClientInstance::parse(&format!("mlkem768x25519plus.native.0rtt.100-40-50.{x_pub}"))
            .unwrap()
            .unwrap(),
    );
    // 1-RTT acquires ticket
    run_roundtrip(&client, &server, true, None, 64).await;

    // Capture the raw wire bytes of a single 0-RTT ClientHello + first record
    let (c_io, mut wire_sink) = tokio::io::duplex(4096);
    let mut c_enc = client.handshake(c_io).await.unwrap();
    c_enc.write_all(b"secret").await.unwrap();
    c_enc.shutdown().await.unwrap();
    drop(c_enc);
    let mut captured = Vec::new();
    wire_sink.read_to_end(&mut captured).await.unwrap();

    // First delivery succeeds
    let (mut feed1, s_io1) = tokio::io::duplex(4096);
    let c1 = captured.clone();
    let w1 = tokio::spawn(async move {
        feed1.write_all(&c1).await.unwrap();
        feed1.shutdown().await.unwrap();
    });
    let mut s_enc1 = server.handshake(s_io1).await.unwrap();
    let mut got = [0u8; 6];
    s_enc1.read_exact(&mut got).await.unwrap();
    assert_eq!(&got, b"secret");
    w1.await.unwrap();

    // Exact replay MUST be rejected with "replay detected"
    let (mut feed2, s_io2) = tokio::io::duplex(4096);
    let w2 = tokio::spawn(async move {
        let _ = feed2.write_all(&captured).await;
        let _ = feed2.shutdown().await;
    });
    let err = server
        .handshake(s_io2)
        .await
        .err()
        .expect("replay must fail");
    assert!(
        err.to_string().contains("replay detected"),
        "unexpected replay error: {err}"
    );
    let _ = w2.await;
}

#[tokio::test]
async fn nonce_rollover_rekeys_both_sides_seamlessly() {
    let (x_priv, x_pub, _) = gen_x25519("").unwrap();
    let server = Arc::new(
        ServerInstance::parse(&format!("mlkem768x25519plus.native.0s.100-40-50.{x_priv}"))
            .unwrap()
            .unwrap(),
    );
    let client = Arc::new(
        ClientInstance::parse(&format!("mlkem768x25519plus.native.1rtt.100-40-50.{x_pub}"))
            .unwrap()
            .unwrap(),
    );
    let (c_io, s_io) = tokio::io::duplex(65536);
    let srv_task = tokio::spawn(async move { server.handshake(s_io).await.unwrap() });
    let mut c_enc = client.handshake(c_io).await.unwrap();
    let mut s_enc = srv_task.await.unwrap();

    // Prime one message to clear server's deferred peer_padding on client
    c_enc.write_all(b"warmup").await.unwrap();
    c_enc.flush().await.unwrap();
    let mut w = [0u8; 6];
    s_enc.read_exact(&mut w).await.unwrap();
    assert_eq!(&w, b"warmup");
    s_enc.write_all(b"ready!").await.unwrap();
    s_enc.flush().await.unwrap();
    c_enc.read_exact(&mut w).await.unwrap();
    assert_eq!(&w, b"ready!");

    // Set nonces right at MAX_NONCE on both sides so the next record triggers rekeying!
    c_enc.set_nonces_for_test(MAX_NONCE, MAX_NONCE);
    s_enc.set_nonces_for_test(MAX_NONCE, MAX_NONCE);

    for msg in [b"triggers-rekey-1".as_slice(), b"after-rekey-2".as_slice()] {
        c_enc.write_all(msg).await.unwrap();
        c_enc.flush().await.unwrap();
        let mut buf = vec![0u8; msg.len()];
        s_enc.read_exact(&mut buf).await.unwrap();
        assert_eq!(buf, msg);

        s_enc.write_all(msg).await.unwrap();
        s_enc.flush().await.unwrap();
        c_enc.read_exact(&mut buf).await.unwrap();
        assert_eq!(buf, msg);
    }
}

#[tokio::test]
async fn vision_direct_copy_works_over_vless_encryption_all_xor_modes() {
    let (x_priv, x_pub, _) = gen_x25519("").unwrap();
    let uuid = Uuid::parse_str("4a07b40a-4d43-4136-a19a-e45d2271641a").unwrap();
    let target = SocksAddr::Domain("inner.tls13.test".to_owned(), 443);
    let addons = VlessAddons {
        flow: FLOW_VISION.to_owned(),
        seed: Vec::new(),
    };

    // Synthetic inner TLS 1.3 handshake records matching Vision's TlsFilter!
    let fake_client_hello = {
        let mut b = vec![0x16, 0x03, 0x01, 0x00, 0x20];
        b.extend_from_slice(&[0x01; 32]);
        b
    };
    let fake_server_hello_tls13 = {
        // ServerHello (>=79 bytes) with 32-byte session_id, cipher 0x1301, and supported_versions 0x0304
        let mut body = vec![
            0x02, 0x00, 0x00, 0x00, // HandshakeType::ServerHello + 3-byte len placeholder
            0x03, 0x03, // legacy_version
        ];
        body.extend_from_slice(&[0xaa; 32]); // random
        body.push(32); // session_id len
        body.extend_from_slice(&[0xbb; 32]); // session_id
        body.extend_from_slice(&[0x13, 0x01]); // TLS_AES_128_GCM_SHA256
        body.push(0); // compression
        // extensions: len=6, ext_type=0x002b, ext_len=2, version=0x0304
        body.extend_from_slice(&[0x00, 0x06, 0x00, 0x2b, 0x00, 0x02, 0x03, 0x04]);
        let hs_len = body.len() - 4;
        body[1] = ((hs_len >> 16) & 0xff) as u8;
        body[2] = ((hs_len >> 8) & 0xff) as u8;
        body[3] = (hs_len & 0xff) as u8;
        let mut rec = vec![0x16, 0x03, 0x03, (body.len() >> 8) as u8, body.len() as u8];
        rec.extend_from_slice(&body);
        rec
    };
    let fake_app_data = {
        let mut rec = vec![0x17, 0x03, 0x03, 0x00, 0x20];
        rec.extend_from_slice(&[0x42; 32]);
        rec
    };

    for mode in ["native", "xorpub", "random"] {
        let server = Arc::new(
            ServerInstance::parse(&format!(
                "mlkem768x25519plus.{mode}.600s.100-40-50.{x_priv}"
            ))
            .unwrap()
            .unwrap(),
        );
        let client = Arc::new(
            ClientInstance::parse(&format!("mlkem768x25519plus.{mode}.0rtt.100-40-50.{x_pub}"))
                .unwrap()
                .unwrap(),
        );

        // Run twice: 1st = 1-RTT, 2nd = 0-RTT!
        for pass in 0..2 {
            let (c_io, s_io) = tokio::io::duplex(65536);
            let srv = Arc::clone(&server);
            let cli = Arc::clone(&client);
            let ch = fake_client_hello.clone();
            let sh = fake_server_hello_tls13.clone();
            let app = fake_app_data.clone();
            let t = target.clone();
            let a = addons.clone();

            let srv_task = tokio::spawn(async move {
                let mut enc = srv.handshake(s_io).await.unwrap();
                let req = read_request_header(&mut enc).await.unwrap();
                assert_eq!(req.uuid, uuid);
                assert_eq!(req.addons.flow, FLOW_VISION);
                let mut vis = VisionStream::server(enc, uuid).unwrap();

                let mut got_ch = vec![0u8; ch.len()];
                vis.read_exact(&mut got_ch).await.unwrap();
                assert_eq!(got_ch, ch);

                vis.write_all(&sh).await.unwrap();
                vis.flush().await.unwrap();

                // Read client's first TLS 1.3 ApplicationData -> server read switches direct!
                let mut got_app = vec![0u8; app.len()];
                vis.read_exact(&mut got_app).await.unwrap();
                assert_eq!(got_app, app);

                // Write server's TLS 1.3 ApplicationData -> server write switches direct!
                vis.write_all(&app).await.unwrap();
                vis.flush().await.unwrap();

                // Subsequent direct-copy bidirectional transfer!
                let mut direct_msg = vec![0u8; 16_384];
                vis.read_exact(&mut direct_msg).await.unwrap();
                assert!(
                    vis.is_read_direct(),
                    "server read should be direct (mode={mode}, pass={pass})"
                );
                assert!(
                    vis.is_write_direct(),
                    "server write should be direct (mode={mode}, pass={pass})"
                );
                vis.write_all(&direct_msg).await.unwrap();
                vis.shutdown().await.unwrap();
            });

            let enc = cli.handshake(c_io).await.unwrap();
            let mut vis = VisionStream::client(enc, uuid, CMD_TCP, Some(&t), &a).unwrap();

            vis.write_all(&fake_client_hello).await.unwrap();
            vis.flush().await.unwrap();

            let mut got_sh = vec![0u8; fake_server_hello_tls13.len()];
            vis.read_exact(&mut got_sh).await.unwrap();
            assert_eq!(got_sh, fake_server_hello_tls13);

            vis.write_all(&fake_app_data).await.unwrap();
            vis.flush().await.unwrap();

            let mut got_app = vec![0u8; fake_app_data.len()];
            vis.read_exact(&mut got_app).await.unwrap();
            assert_eq!(got_app, fake_app_data);

            let direct_payload: Vec<u8> = (0..16_384).map(|i| ((i * 19 + 5) % 251) as u8).collect();
            vis.write_all(&direct_payload).await.unwrap();
            vis.flush().await.unwrap();
            let mut echoed = vec![0u8; direct_payload.len()];
            vis.read_exact(&mut echoed).await.unwrap();
            assert_eq!(echoed, direct_payload);
            assert!(
                vis.is_read_direct(),
                "client read should be direct (mode={mode}, pass={pass})"
            );
            assert!(
                vis.is_write_direct(),
                "client write should be direct (mode={mode}, pass={pass})"
            );
            vis.shutdown().await.unwrap();
            srv_task.await.unwrap();
        }
    }
}

#[tokio::test]
#[ignore = "requires MAHORO_VLESS_ENC_PEER compiled against pinned reference/mihomo"]
async fn cross_interops_with_pinned_go_peer_for_both_aes_and_chacha() {
    let peer = std::env::var("MAHORO_VLESS_ENC_PEER")
        .expect("set MAHORO_VLESS_ENC_PEER to compiled vless-encryption-peer.go");
    let (x_priv, x_pub, _) = gen_x25519("").unwrap();
    let (ml_seed, ml_pub, _) = gen_mlkem768("").unwrap();

    for mode in ["native", "xorpub", "random"] {
        for use_aes in [true, false] {
            let dec = format!("mlkem768x25519plus.{mode}.600s.100-40-60.{x_priv}.{ml_seed}");
            let enc = format!("mlkem768x25519plus.{mode}.0rtt.100-40-60.{x_pub}.{ml_pub}");

            // Direction 1: Rust client -> Go server (both 1-RTT and 0-RTT, testing AES AND ChaCha20!)
            let mut child = std::process::Command::new(&peer)
                .args(["server", &dec])
                .stdout(std::process::Stdio::piped())
                .stderr(std::process::Stdio::inherit())
                .spawn()
                .unwrap();
            let mut stdout = std::io::BufReader::new(child.stdout.take().unwrap());
            let mut addr_line = String::new();
            std::io::BufRead::read_line(&mut stdout, &mut addr_line).unwrap();
            let addr = addr_line.trim().to_owned();

            let client = Arc::new(ClientInstance::parse(&enc).unwrap().unwrap());
            for pass in 0..2 {
                let tcp = tokio::net::TcpStream::connect(&addr).await.unwrap();
                let stream = client.handshake_with_aes(tcp, use_aes).await.unwrap();
                let payload: Vec<u8> = (0..32_768)
                    .map(|i| ((i * 31 + pass * 17) % 251) as u8)
                    .collect();
                let write_copy = payload.clone();
                let (mut r, mut w) = tokio::io::split(stream);
                let wt = tokio::spawn(async move {
                    w.write_all(&write_copy).await.unwrap();
                    w.shutdown().await.unwrap();
                });
                let mut echoed = vec![0u8; payload.len()];
                r.read_exact(&mut echoed).await.unwrap();
                wt.await.unwrap();
                assert_eq!(
                    echoed, payload,
                    "Rust->Go mismatch mode={mode} aes={use_aes} pass={pass}"
                );
            }
            let _ = child.kill();
            let _ = child.wait();

            // Direction 2: Go client -> Rust server (Go client forced to use_aes=true/false)
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let listen_addr = listener.local_addr().unwrap().to_string();
            let server = Arc::new(ServerInstance::parse(&dec).unwrap().unwrap());
            let srv_task = tokio::spawn({
                let server = Arc::clone(&server);
                async move {
                    for _ in 0..2 {
                        let (tcp, _) = listener.accept().await.unwrap();
                        let mut stream = server.handshake(tcp).await.unwrap();
                        let mut buf = Vec::new();
                        stream.read_to_end(&mut buf).await.unwrap();
                        stream.write_all(&buf).await.unwrap();
                        stream.shutdown().await.unwrap();
                    }
                }
            });
            let aes_flag = if use_aes { "aes" } else { "chacha" };
            let peer_clone = peer.clone();
            let enc_clone = enc.clone();
            let status = tokio::task::spawn_blocking(move || {
                std::process::Command::new(&peer_clone)
                    .args(["client", &listen_addr, &enc_clone, aes_flag])
                    .status()
                    .unwrap()
            })
            .await
            .unwrap();
            assert!(
                status.success(),
                "Go->Rust failed mode={mode} aes={use_aes}"
            );
            srv_task.await.unwrap();
        }
    }
}
