use std::sync::Arc;

use mahoro_openvpn::client_config::ClientConfig;
use rcgen::{
    BasicConstraints, Certificate, CertificateParams, ExtendedKeyUsagePurpose, IsCa, Issuer,
    KeyPair,
};
use rustls::pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer};
use rustls::server::WebPkiClientVerifier;
use rustls::{
    CertificateError, ClientConnection, Error, RootCertStore, ServerConfig, ServerConnection,
};

#[test]
fn private_ca_profile_checks_the_chain_and_sends_the_configured_identity() {
    let (ca, issuer) = generate_ca("OpenVPN fixture CA");
    let server_key = KeyPair::generate().unwrap();
    let client_key = KeyPair::generate().unwrap();
    let mut server = CertificateParams::new(vec!["vpn.fixture.test".to_owned()]).unwrap();
    server.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
    let server = server.signed_by(&server_key, &issuer).unwrap();
    let mut client = CertificateParams::default();
    client.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth];
    let client = client.signed_by(&client_key, &issuer).unwrap();

    let root = ca.pem();
    let identity = client.pem();
    let key = client_key.serialize_pem();
    let mut client_roots = RootCertStore::empty();
    client_roots.add(ca.der().clone()).unwrap();
    #[expect(
        deprecated,
        reason = "match the OpenVPN fixture's ring-only TLS backend"
    )]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let verifier =
        WebPkiClientVerifier::builder_with_provider(Arc::new(client_roots), provider.clone())
            .build()
            .unwrap();
    let other_root = generate_ca("Unrelated fixture CA").0.pem();
    for version in [&rustls::version::TLS12, &rustls::version::TLS13] {
        let server_config = Arc::new(
            ServerConfig::builder_with_provider(provider.clone())
                .with_protocol_versions(&[version])
                .unwrap()
                .with_client_cert_verifier(verifier.clone())
                .with_single_cert(
                    vec![server.der().clone()],
                    PrivateKeyDer::from(PrivatePkcs8KeyDer::from(server_key.serialize_der())),
                )
                .unwrap(),
        );
        let mut config = ClientConfig {
            host: "127.0.0.1",
            port: 443,
            ca: root.as_bytes(),
            cert: identity.as_bytes(),
            key: key.as_bytes(),
            ..ClientConfig::default()
        };
        let prepared = config.prepare().unwrap();
        let client_tls = prepared.tls_config(provider.clone()).unwrap();
        let mut peer = ServerConnection::new(server_config.clone()).unwrap();
        let mut tunnel = client_tls.connection().unwrap();
        handshake(&mut tunnel, &mut peer).unwrap();
        assert_eq!(tunnel.protocol_version(), Some(version.version));
        assert_eq!(peer.peer_certificates().unwrap(), [client.der().clone()]);
        assert!(peer.server_name().is_none());

        config.ca = other_root.as_bytes();
        let wrong_root = config
            .prepare()
            .unwrap()
            .tls_config(provider.clone())
            .unwrap();
        let mut tunnel = wrong_root.connection().unwrap();
        let mut peer = ServerConnection::new(server_config).unwrap();
        let result = handshake(&mut tunnel, &mut peer);
        assert_eq!(
            result,
            Err(Error::InvalidCertificate(CertificateError::UnknownIssuer))
        );
    }
}

fn generate_ca(name: &str) -> (Certificate, Issuer<'static, KeyPair>) {
    let key = KeyPair::generate().unwrap();
    let mut params = CertificateParams::default();
    params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    params
        .distinguished_name
        .push(rcgen::DnType::CommonName, name);
    let certificate = params.self_signed(&key).unwrap();
    (certificate, Issuer::new(params, key))
}

fn handshake(client: &mut ClientConnection, server: &mut ServerConnection) -> Result<(), Error> {
    let mut wire = Vec::new();
    for _ in 0..16 {
        if !client.is_handshaking() && !server.is_handshaking() {
            return Ok(());
        }
        wire.clear();
        client.write_tls(&mut wire).expect("memory write");
        if !wire.is_empty() {
            server.read_tls(&mut wire.as_slice()).expect("memory read");
            server.process_new_packets()?;
        }
        wire.clear();
        server.write_tls(&mut wire).expect("memory write");
        if !wire.is_empty() {
            client.read_tls(&mut wire.as_slice()).expect("memory read");
            client.process_new_packets()?;
        }
    }
    Err(Error::General(
        "fixture TLS handshake did not finish".to_owned(),
    ))
}
