use std::sync::Arc;

use mahoro_tls::ca::build_server_config;
use mahoro_tls::client::{TlsClient, TlsClientOptions};
use mahoro_tls::record_tls::{ProxyClose, RecordTlsStream};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use uuid::Uuid;

use crate::socks5::SocksAddr;
use crate::vless::{CMD_TCP, FLOW_VISION, VlessAddons, read_request_header};

use super::filter::{TLS_APPLICATION_DATA_START, TLS13_SUPPORTED_VERSIONS, TlsFilter};
use super::padding::{
    BUFFER_LIMIT, COMMAND_PADDING_CONTINUE, PADDING_HEADER_LEN, append_padded, reshape_buffer,
};
use super::{ERR_NOT_TLS13, VisionStream};

fn make_cert() -> (Vec<u8>, Vec<u8>) {
    let cert = rcgen::generate_simple_self_signed(vec!["localhost".to_owned()]).unwrap();
    (
        cert.cert.pem().into_bytes(),
        cert.signing_key.serialize_pem().into_bytes(),
    )
}

fn synthetic_server_hello(cipher: u16, tls13: bool) -> Vec<u8> {
    let mut body = Vec::new();
    body.extend_from_slice(&[0x03, 0x03]); // legacy_version
    body.extend_from_slice(&[0x11; 32]); // random
    body.push(32); // session_id_len
    body.extend_from_slice(&[0x22; 32]); // session_id
    body.extend_from_slice(&cipher.to_be_bytes());
    body.push(0x00); // compression_method
    let mut extensions = Vec::new();
    if tls13 {
        extensions.extend_from_slice(&TLS13_SUPPORTED_VERSIONS);
    } else {
        extensions.extend_from_slice(&[0x00, 0x17, 0x00, 0x00]); // extended_master_secret
    }
    body.extend_from_slice(&(extensions.len() as u16).to_be_bytes());
    body.extend_from_slice(&extensions);

    let mut handshake = Vec::new();
    handshake.push(0x02); // ServerHello
    let len = body.len();
    handshake.push(((len >> 16) & 0xff) as u8);
    handshake.push(((len >> 8) & 0xff) as u8);
    handshake.push((len & 0xff) as u8);
    handshake.extend_from_slice(&body);

    let mut record = Vec::new();
    record.extend_from_slice(&[0x16, 0x03, 0x03]);
    record.extend_from_slice(&(handshake.len() as u16).to_be_bytes());
    record.extend_from_slice(&handshake);
    record
}

#[test]
fn filter_tls_detects_tls13_excludes_ccm8_and_handles_split_server_hello() {
    for cipher in [0x1301u16, 0x1302, 0x1303, 0x1304] {
        let mut filter = TlsFilter::default();
        let hello = synthetic_server_hello(cipher, true);
        let (first, second) = hello.split_at(80);
        filter.filter_tls(first);
        assert!(filter.is_tls());
        assert!(filter.is_tls12_or_above());
        assert!(!filter.enable_xtls());
        filter.filter_tls(second);
        assert!(filter.enable_xtls());
        assert_eq!(filter.packets_to_filter(), 0);
    }

    // TLS_AES_128_CCM_8_SHA256 (0x1305) must NOT enable XTLS direct copy.
    let mut ccm8 = TlsFilter::default();
    ccm8.filter_tls(&synthetic_server_hello(0x1305, true));
    assert!(ccm8.is_tls());
    assert!(ccm8.is_tls12_or_above());
    assert!(!ccm8.enable_xtls());
    assert_eq!(ccm8.packets_to_filter(), 0);

    // TLS 1.2 ServerHello stops filtering without enabling XTLS.
    let mut tls12 = TlsFilter::default();
    tls12.filter_tls(&synthetic_server_hello(0xc02f, false));
    assert!(tls12.is_tls());
    assert!(tls12.is_tls12_or_above());
    assert!(!tls12.enable_xtls());
    assert_eq!(tls12.packets_to_filter(), 0);
}

#[test]
fn reshape_and_padding_match_xray_limits() {
    let mut big = vec![0xaa; 10_000];
    big[5000..5003].copy_from_slice(&TLS_APPLICATION_DATA_START);
    let chunks = reshape_buffer(&big);
    assert_eq!(chunks.len(), 2);
    assert_eq!(chunks[0].len(), 5000);
    assert!(chunks[1].starts_with(&TLS_APPLICATION_DATA_START));
    assert!(chunks.iter().all(|chunk| chunk.len() < BUFFER_LIMIT));

    let uid = *Uuid::new_v4().as_bytes();
    let mut once = Some(uid);
    let mut out = Vec::new();
    append_padded(
        &mut out,
        b"hello",
        COMMAND_PADDING_CONTINUE,
        &mut once,
        true,
    );
    assert!(once.is_none());
    assert_eq!(&out[..16], &uid);
    assert_eq!(out[16], COMMAND_PADDING_CONTINUE);
    assert_eq!(u16::from_be_bytes([out[17], out[18]]), 5);
    let pad_len = usize::from(u16::from_be_bytes([out[19], out[20]]));
    assert!((895..1395).contains(&pad_len));
    assert_eq!(out.len(), PADDING_HEADER_LEN + 5 + pad_len);
}

#[tokio::test]
async fn inner_tls13_triggers_bidirectional_direct_copy() {
    let (outer_cert, outer_key) = make_cert();
    let (inner_cert, inner_key) = make_cert();
    let outer_srv_cfg = build_server_config(&outer_cert, &outer_key, vec![]).unwrap();
    let inner_srv_cfg = build_server_config(&inner_cert, &inner_key, vec![]).unwrap();
    let outer_cli_opts = TlsClientOptions {
        server_name: Some("localhost".to_owned()),
        custom_ca_pems: vec![String::from_utf8(outer_cert).unwrap()],
        disable_embed_ca: true,
        ..Default::default()
    };
    let inner_cli_opts = TlsClientOptions {
        server_name: Some("localhost".to_owned()),
        custom_ca_pems: vec![String::from_utf8(inner_cert).unwrap()],
        disable_embed_ca: true,
        ..Default::default()
    };

    let uid = Uuid::new_v4();
    let target = SocksAddr::Domain("inner.example".to_owned(), 443);
    let addons = VlessAddons {
        flow: FLOW_VISION.to_owned(),
        seed: Vec::new(),
    };
    let payload: Vec<u8> = (0..131_072u32).map(|i| (i % 251) as u8).collect();
    let server_payload = payload.clone();

    let (c_wire, s_wire) = tokio::io::duplex(32 * 1024);
    let server_task = tokio::spawn(async move {
        let mut outer = RecordTlsStream::accept_server(s_wire, outer_srv_cfg)
            .await
            .unwrap();
        let req = read_request_header(&mut outer).await.unwrap();
        assert_eq!(req.uuid, uid);
        assert_eq!(req.addons.flow, FLOW_VISION);
        let vision = VisionStream::server(outer, req.uuid).unwrap();

        let mut inner = RecordTlsStream::accept_server(vision, inner_srv_cfg)
            .await
            .unwrap();
        let mut recv = vec![0u8; server_payload.len()];
        inner.read_exact(&mut recv).await.unwrap();
        assert_eq!(recv, server_payload);
        inner.write_all(&recv).await.unwrap();
        inner.flush().await.unwrap();
        inner.shutdown().await.unwrap();
        let mut eof = [0u8; 1];
        assert_eq!(inner.read(&mut eof).await.unwrap(), 0);

        let vision = inner.get_ref();
        assert!(vision.is_read_direct(), "server read should switch direct");
        assert!(
            vision.is_write_direct(),
            "server write should switch direct"
        );
    });

    let outer = RecordTlsStream::connect_client(c_wire, &outer_cli_opts, "localhost")
        .await
        .unwrap();
    let vision = VisionStream::client(outer, uid, CMD_TCP, Some(&target), &addons).unwrap();
    let inner_client = TlsClient::new(&inner_cli_opts).unwrap();
    let mut inner = inner_client.connect(vision, "localhost").await.unwrap();

    inner.write_all(&payload).await.unwrap();
    inner.flush().await.unwrap();
    let mut echoed = vec![0u8; payload.len()];
    inner.read_exact(&mut echoed).await.unwrap();
    assert_eq!(echoed, payload);
    inner.shutdown().await.unwrap();

    let (vision, _) = inner.into_inner();
    assert!(vision.is_read_direct(), "client read should switch direct");
    assert!(
        vision.is_write_direct(),
        "client write should switch direct"
    );
    server_task.await.unwrap();
}

#[tokio::test]
async fn inner_tls12_falls_back_to_padding_end_without_direct_copy() {
    let (outer_cert, outer_key) = make_cert();
    let (inner_cert, inner_key) = make_cert();
    let outer_srv_cfg = build_server_config(&outer_cert, &outer_key, vec![]).unwrap();
    let inner_srv_cfg = build_server_config(&inner_cert, &inner_key, vec![]).unwrap();
    let outer_cli_opts = TlsClientOptions {
        server_name: Some("localhost".to_owned()),
        custom_ca_pems: vec![String::from_utf8(outer_cert).unwrap()],
        disable_embed_ca: true,
        ..Default::default()
    };
    let inner_cli_opts = TlsClientOptions {
        server_name: Some("localhost".to_owned()),
        custom_ca_pems: vec![String::from_utf8(inner_cert).unwrap()],
        disable_embed_ca: true,
        ..Default::default()
    };

    let uid = Uuid::new_v4();
    let target = SocksAddr::Domain("tls12.example".to_owned(), 443);
    let addons = VlessAddons {
        flow: FLOW_VISION.to_owned(),
        seed: Vec::new(),
    };
    let payload = vec![0x42u8; 32 * 1024];
    let server_payload = payload.clone();

    let (c_wire, s_wire) = tokio::io::duplex(32 * 1024);
    let server_task = tokio::spawn(async move {
        let mut outer = RecordTlsStream::accept_server(s_wire, outer_srv_cfg)
            .await
            .unwrap();
        let req = read_request_header(&mut outer).await.unwrap();
        let vision = VisionStream::server(outer, req.uuid).unwrap();
        let mut inner = RecordTlsStream::accept_server(vision, inner_srv_cfg)
            .await
            .unwrap();
        let mut recv = vec![0u8; server_payload.len()];
        inner.read_exact(&mut recv).await.unwrap();
        assert_eq!(recv, server_payload);
        inner.write_all(&recv).await.unwrap();
        inner.flush().await.unwrap();
        inner.shutdown().await.unwrap();
        let mut eof = [0u8; 1];
        assert_eq!(inner.read(&mut eof).await.unwrap(), 0);
        let vision = inner.get_ref();
        assert!(!vision.is_read_direct());
        assert!(!vision.is_write_direct());
    });

    let outer = RecordTlsStream::connect_client(c_wire, &outer_cli_opts, "localhost")
        .await
        .unwrap();
    let vision = VisionStream::client(outer, uid, CMD_TCP, Some(&target), &addons).unwrap();
    let inner_client = TlsClient::new_tls12(&inner_cli_opts).unwrap();
    let mut inner = inner_client.connect(vision, "localhost").await.unwrap();
    inner.write_all(&payload).await.unwrap();
    inner.flush().await.unwrap();
    let mut echoed = vec![0u8; payload.len()];
    inner.read_exact(&mut echoed).await.unwrap();
    assert_eq!(echoed, payload);
    inner.shutdown().await.unwrap();
    let (vision, _) = inner.into_inner();
    assert!(!vision.is_read_direct());
    assert!(!vision.is_write_direct());
    server_task.await.unwrap();
}

#[tokio::test]
async fn vision_close_requires_a_record_boundary_and_no_response_bytes() {
    let (cert, key) = make_cert();
    let server_cfg = build_server_config(&cert, &key, vec![]).unwrap();
    let client_opts = TlsClientOptions {
        server_name: Some("localhost".to_owned()),
        custom_ca_pems: vec![String::from_utf8(cert).unwrap()],
        disable_embed_ca: true,
        client_fingerprint: Some("chrome".to_owned()),
        ..Default::default()
    };
    let target = SocksAddr::Domain("example.test".to_owned(), 443);
    let addons = VlessAddons {
        flow: FLOW_VISION.to_owned(),
        seed: Vec::new(),
    };
    for (response, notify, tail, expected) in [
        (&[][..], false, &[][..], Some(ProxyClose::Eof)),
        (&[], true, &[], Some(ProxyClose::Notify)),
        (&[0], false, &[], None),
        (&[0], true, &[], None),
        (&[0, 1], true, &[], None),
        (&[0, 0], false, &[], None),
        (&[], false, &[23, 3], None),
        (&[], false, &[23, 3, 3, 0, 17, 0], None),
    ] {
        let (client_io, mut server_io) = tokio::io::duplex(64 * 1024);
        let server = async {
            let mut tls = RecordTlsStream::accept_server(&mut server_io, Arc::clone(&server_cfg))
                .await
                .unwrap();
            read_request_header(&mut tls).await.unwrap();
            tls.write_all(response).await.unwrap();
            if notify {
                tls.shutdown().await.unwrap();
            } else {
                tls.flush().await.unwrap();
                drop(tls);
                server_io.write_all(tail).await.unwrap();
                server_io.shutdown().await.unwrap();
            }
        };
        let client = async {
            let tls = RecordTlsStream::connect_shaped(client_io, &client_opts, "localhost")
                .await
                .unwrap();
            let mut stream =
                VisionStream::client(tls, Uuid::new_v4(), CMD_TCP, Some(&target), &addons).unwrap();
            stream.write_all(b"x").await.unwrap();
            stream.flush().await.unwrap();
            stream.read_u8().await.unwrap_err()
        };
        let ((), err) = tokio::join!(server, client);
        assert_eq!(err.kind(), std::io::ErrorKind::UnexpectedEof);
        assert_eq!(ProxyClose::from_error(&err), expected);
        assert_eq!(
            ProxyClose::from_error(&std::io::Error::other(err)),
            expected
        );
    }
}

#[tokio::test]
async fn server_speaks_first_plaintext_and_large_writes_work() {
    let (outer_cert, outer_key) = make_cert();
    let outer_srv_cfg = build_server_config(&outer_cert, &outer_key, vec![]).unwrap();
    let outer_cli_opts = TlsClientOptions {
        server_name: Some("localhost".to_owned()),
        custom_ca_pems: vec![String::from_utf8(outer_cert).unwrap()],
        disable_embed_ca: true,
        ..Default::default()
    };

    let uid = Uuid::new_v4();
    let target = SocksAddr::Domain("banner.example".to_owned(), 22);
    let addons = VlessAddons {
        flow: FLOW_VISION.to_owned(),
        seed: Vec::new(),
    };
    let big = vec![0x33u8; 24_000];
    let big_expected = big.clone();

    let (c_wire, s_wire) = tokio::io::duplex(32 * 1024);
    let server_task = tokio::spawn(async move {
        let mut outer = RecordTlsStream::accept_server(s_wire, outer_srv_cfg)
            .await
            .unwrap();
        let req = read_request_header(&mut outer).await.unwrap();
        let mut vision = VisionStream::server(outer, req.uuid).unwrap();

        // Server writes banner before client sends any application payload.
        vision.write_all(b"SSH-2.0-MAHORO\r\n").await.unwrap();
        vision.flush().await.unwrap();

        // Receive 10 chunks (triggers `commandPaddingEnd` after 8 packets) + a 24 KiB write.
        for i in 0u8..10 {
            let mut msg = [0u8; 4];
            vision.read_exact(&mut msg).await.unwrap();
            assert_eq!(msg, [i; 4]);
            vision.write_all(&msg).await.unwrap();
            vision.flush().await.unwrap();
        }
        let mut big_recv = vec![0u8; big_expected.len()];
        vision.read_exact(&mut big_recv).await.unwrap();
        assert_eq!(big_recv, big_expected);
        vision.write_all(&big_recv).await.unwrap();
        vision.flush().await.unwrap();
        assert!(!vision.is_read_direct());
        assert!(!vision.is_write_direct());
    });

    let outer = RecordTlsStream::connect_client(c_wire, &outer_cli_opts, "localhost")
        .await
        .unwrap();
    let mut vision = VisionStream::client(outer, uid, CMD_TCP, Some(&target), &addons).unwrap();
    // Simulate `tunnel.rs` empty handshake write when client has no initial payload yet.
    assert_eq!(vision.write(&[]).await.unwrap(), 0);
    vision.flush().await.unwrap();

    let mut banner = [0u8; 16];
    vision.read_exact(&mut banner).await.unwrap();
    assert_eq!(&banner, b"SSH-2.0-MAHORO\r\n");

    for i in 0u8..10 {
        vision.write_all(&[i; 4]).await.unwrap();
        vision.flush().await.unwrap();
        let mut reply = [0u8; 4];
        vision.read_exact(&mut reply).await.unwrap();
        assert_eq!(reply, [i; 4]);
    }
    vision.write_all(&big).await.unwrap();
    vision.flush().await.unwrap();
    let mut big_reply = vec![0u8; big.len()];
    vision.read_exact(&mut big_reply).await.unwrap();
    assert_eq!(big_reply, big);
    server_task.await.unwrap();
}

#[tokio::test]
async fn vision_rejects_tls12_outer_and_uuid_mismatch() {
    let (cert, key) = make_cert();
    let srv_cfg = build_server_config(&cert, &key, vec![]).unwrap();
    let cli_opts = TlsClientOptions {
        server_name: Some("localhost".to_owned()),
        custom_ca_pems: vec![String::from_utf8(cert).unwrap()],
        disable_embed_ca: true,
        ..Default::default()
    };

    // TLS 1.2 outer must fail with ERR_NOT_TLS13.
    let (c_wire, s_wire) = tokio::io::duplex(16 * 1024);
    let srv = tokio::spawn(async move {
        let outer = RecordTlsStream::accept_server(s_wire, Arc::clone(&srv_cfg))
            .await
            .unwrap();
        let err = match VisionStream::server(outer, Uuid::new_v4()) {
            Ok(_) => panic!("TLS 1.2 outer must fail"),
            Err(err) => err,
        };
        assert!(err.to_string().contains(ERR_NOT_TLS13), "{err}");
    });
    let tls12_cfg = TlsClient::new_tls12(&cli_opts).unwrap();
    let _c = tls12_cfg.connect(c_wire, "localhost").await.unwrap();
    srv.await.unwrap();

    // UUID mismatch in Vision padding header must be rejected.
    let (cert2, key2) = make_cert();
    let srv_cfg2 = build_server_config(&cert2, &key2, vec![]).unwrap();
    let cli_opts2 = TlsClientOptions {
        server_name: Some("localhost".to_owned()),
        custom_ca_pems: vec![String::from_utf8(cert2).unwrap()],
        disable_embed_ca: true,
        ..Default::default()
    };
    let uid_client = Uuid::new_v4();
    let uid_wrong = Uuid::new_v4();
    let target = SocksAddr::Domain("mismatch.example".to_owned(), 443);
    let addons = VlessAddons {
        flow: FLOW_VISION.to_owned(),
        seed: Vec::new(),
    };
    let (c_wire, s_wire) = tokio::io::duplex(16 * 1024);
    let srv = tokio::spawn(async move {
        let mut outer = RecordTlsStream::accept_server(s_wire, srv_cfg2)
            .await
            .unwrap();
        let _req = read_request_header(&mut outer).await.unwrap();
        let mut vision = VisionStream::server(outer, uid_wrong).unwrap();
        let mut buf = [0u8; 16];
        let err = vision.read(&mut buf).await.unwrap_err();
        assert!(
            err.to_string()
                .contains("XTLS Vision server responded unknown UUID:"),
            "{err}"
        );
    });
    let outer = RecordTlsStream::connect_client(c_wire, &cli_opts2, "localhost")
        .await
        .unwrap();
    let mut client =
        VisionStream::client(outer, uid_client, CMD_TCP, Some(&target), &addons).unwrap();
    client.write_all(b"hello").await.unwrap();
    client.flush().await.unwrap();
    srv.await.unwrap();
}
