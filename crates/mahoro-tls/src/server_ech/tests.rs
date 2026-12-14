use super::*;
use rustls::client::{EchConfig as ClientEchConfig, EchMode, EchStatus};
use rustls::pki_types::{EchConfigListBytes, PrivatePkcs8KeyDer, ServerName};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

fn append(out: &mut Vec<u8>, value: &[u8]) {
    out.extend_from_slice(&u16::try_from(value.len()).unwrap().to_be_bytes());
    out.extend_from_slice(value);
}

fn key(aead: u8) -> (Vec<u8>, Vec<u8>) {
    let (public, private) = quic_suites()[0].generate_key_pair().unwrap();
    let mut contents = vec![0, 0, 32];
    append(&mut contents, &public.0);
    append(&mut contents, &[0, 1, 0, aead]);
    contents.extend_from_slice(b"\x00\x0bpublic.test\x00\x00");
    let mut config = vec![0xfe, 0x0d];
    append(&mut config, &contents);
    let mut keys = Vec::new();
    append(&mut keys, private.secret_bytes());
    append(&mut keys, &config);
    let mut list = Vec::new();
    append(&mut list, &config);
    (list, keys)
}

fn bundle(bytes: Vec<u8>) -> Vec<u8> {
    pem::encode(&pem::Pem::new("ECH KEYS", bytes)).into_bytes()
}

#[test]
fn rejects_incomplete_key_bundles() {
    let (_, key) = key(1);
    for len in 0..key.len() {
        assert!(ServerEchKeys::from_pem(&bundle(key[..len].to_vec())).is_err());
    }
    let mut malformed = key.clone();
    malformed.remove(2);
    malformed[1] = 31;
    assert!(ServerEchKeys::from_pem(&bundle(malformed)).is_err());
    let mut trailing = bundle(key);
    trailing.push(b'x');
    assert!(ServerEchKeys::from_pem(&trailing).is_err());
}

#[tokio::test]
async fn opens_each_cipher_suite_and_retains_keys_during_retry() {
    for aead in 1..=3 {
        let (list, bytes) = key(aead);
        let mut both = key(aead).1;
        both.extend_from_slice(&bytes);
        let keys = ServerEchKeys::from_pem(&bundle(both)).unwrap();
        assert!(keys.reload(&bundle([bytes, vec![0]].concat())).is_err());
        for retry in [false, true] {
            let pair = rcgen::generate_simple_self_signed(vec!["private.test".into()]).unwrap();
            let mut provider = rustls_jls::crypto::ring::default_provider();
            if retry {
                provider.kx_groups = vec![rustls_jls::crypto::ring::kx_group::SECP256R1];
            }
            let mut server = rustls_jls::ServerConfig::builder_with_provider(Arc::new(provider))
                .with_safe_default_protocol_versions()
                .unwrap()
                .with_no_client_auth()
                .with_single_cert(
                    vec![pair.cert.der().clone()],
                    PrivatePkcs8KeyDer::from(pair.signing_key.serialize_der()).into(),
                )
                .unwrap();
            server.ech_keys = Some(if retry {
                Arc::new(AfterOpen(keys.clone(), |_| {}))
            } else {
                Arc::new(keys.clone())
            });
            server.alpn_protocols = vec![b"h2".to_vec()];
            let mut roots = rustls::RootCertStore::empty();
            roots.add(pair.cert.der().clone()).unwrap();
            let ech = ClientEchConfig::new(
                EchConfigListBytes::from(list.as_slice()),
                crate::ech_hpke::all_suites(),
            )
            .unwrap();
            let mut client =
                rustls::ClientConfig::builder_with_provider(crate::ca::default_crypto_provider())
                    .with_ech(EchMode::Enable(ech))
                    .unwrap()
                    .with_root_certificates(roots)
                    .with_no_client_auth();
            client.alpn_protocols = vec![b"h2".to_vec()];
            let connector = tokio_rustls::TlsConnector::from(Arc::new(client));
            let acceptor = tokio_rustls_jls::TlsAcceptor::from(Arc::new(server));
            let (local, peer) = tokio::io::duplex(8192);
            let name = ServerName::try_from("private.test").unwrap();
            let (client, server) =
                tokio::join!(connector.connect(name, local), acceptor.accept(peer));
            let mut client = client.unwrap();
            let mut server = server.unwrap();
            assert_eq!(client.get_ref().1.ech_status(), EchStatus::Accepted);
            assert_eq!(
                client.get_ref().1.handshake_kind(),
                Some(if retry {
                    rustls::HandshakeKind::FullWithHelloRetryRequest
                } else {
                    rustls::HandshakeKind::Full
                })
            );
            assert_eq!(server.get_ref().1.server_name(), Some("private.test"));
            assert_eq!(server.get_ref().1.alpn_protocol(), Some(&b"h2"[..]));
            client.write_all(b"echo").await.unwrap();
            client.flush().await.unwrap();
            let mut result = [0; 4];
            server.read_exact(&mut result).await.unwrap();
            assert_eq!(&result, b"echo");

            // A TLS record is larger than the mKCP byte pipe. Re-polling
            // the blocked transport must never encrypt accepted bytes twice.
            let data: Vec<u8> = (0..48_896u32).map(|i| (i / 257) as u8).collect();
            let mut echoed = vec![0; data.len()];
            let transfer = async {
                tokio::try_join!(
                    async {
                        server.write_all(&data).await?;
                        server.flush().await
                    },
                    client.read_exact(&mut echoed),
                )
            };
            tokio::time::timeout(std::time::Duration::from_secs(3), transfer)
                .await
                .expect("stalled TLS write under backpressure")
                .unwrap();
            assert!(echoed == data, "duplicated a partial record");
        }
    }
}

// Rotate the configured keys immediately after authenticating the first
// ClientHello. A retry can only succeed with the retained recipient context.
#[derive(Debug)]
struct AfterOpen(ServerEchKeys, fn(&mut Vec<u8>));

impl ResolvesServerEch for AfterOpen {
    fn open(
        &self,
        suite: HpkeSymmetricCipherSuite,
        enc: &EncapsulatedSecret,
        aad: &[u8],
        ciphertext: &[u8],
    ) -> Option<OpenedClientHello> {
        let mut opened = self.0.open(suite, enc, aad, ciphertext).unwrap();
        self.0.reload(&bundle(key(1).1)).unwrap();
        (self.1)(&mut opened.encoded);
        Some(opened)
    }
}

fn compressed_offset(inner: &[u8]) -> usize {
    assert_eq!(inner[34], 0);
    let mut rest = &inner[35..];
    read_u16_vec(&mut rest, "cipher suites").unwrap();
    rest = &rest[usize::from(rest[0]) + 1..];
    let mut extensions = read_u16_vec(&mut rest, "extensions").unwrap();
    let end = inner.len() - rest.len();
    while !extensions.starts_with(&[0xfd, 0x00]) {
        extensions = &extensions[2..];
        read_u16_vec(&mut extensions, "extension").unwrap();
    }
    end - extensions.len()
}

#[test]
fn rejects_malformed_authenticated_inner_without_using_outer_hello() {
    let (list, bytes) = key(1);
    let pair = rcgen::generate_simple_self_signed(vec!["public.test".into()]).unwrap();
    let identity = ServerIdentity::from_pem(
        pair.cert.pem().as_bytes(),
        pair.signing_key.serialize_pem().as_bytes(),
    )
    .unwrap();
    let ech = ClientEchConfig::new(
        EchConfigListBytes::from(list),
        crate::ech_hpke::all_suites(),
    )
    .unwrap();
    let client = rustls::ClientConfig::builder_with_provider(crate::ca::default_crypto_provider())
        .with_ech(EchMode::Enable(ech))
        .unwrap()
        .with_root_certificates(rustls::RootCertStore::empty())
        .with_no_client_auth();
    let mut client = rustls::ClientConnection::new(
        Arc::new(client),
        ServerName::try_from("private.test").unwrap(),
    )
    .unwrap();
    let mut wire = Vec::new();
    client.write_tls(&mut wire).unwrap();
    let mutations: [fn(&mut Vec<u8>); 5] = [
        |inner| inner.push(1),
        |inner| inner.truncate(33),
        |inner| {
            inner[34] = 1;
            inner.insert(35, 7);
        },
        |inner| {
            let at = compressed_offset(inner);
            inner[at + 5..at + 7].copy_from_slice(&[0xfe, 0x0d]);
        },
        |inner| {
            let at = compressed_offset(inner);
            assert!(inner[at + 4] >= 4);
            inner.copy_within(at + 5..at + 7, at + 7);
        },
    ];
    for mutate in mutations {
        let keys = ServerEchKeys::from_pem(&bundle(bytes.clone())).unwrap();
        let mut config = server_context(&identity, &keys, ClientAuthMode::None, &[]).unwrap();
        Arc::get_mut(&mut config).unwrap().ech_keys = Some(Arc::new(AfterOpen(keys, mutate)));
        let mut server = rustls_jls::ServerConnection::new(config).unwrap();
        server.read_tls(&mut wire.as_slice()).unwrap();
        assert!(matches!(
            server.process_new_packets(),
            Err(rustls_jls::Error::InvalidMessage(_))
        ));
    }
}
