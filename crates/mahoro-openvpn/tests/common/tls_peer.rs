use std::io::{BufRead, BufReader};
use std::process::{Child, ChildStdout, Command, Stdio};
use std::sync::Arc;

use rustls::pki_types::{CertificateDer, ServerName};
use rustls::{ClientConfig, ClientConnection, RootCertStore};

pub(super) fn start(
    command: &mut Command,
) -> (Child, BufReader<ChildStdout>, String, Arc<ClientConfig>) {
    let mut go = command.stdout(Stdio::piped()).spawn().unwrap();
    let mut output = BufReader::new(go.stdout.take().unwrap());
    let mut ready = String::new();
    output.read_line(&mut ready).unwrap();
    let (address, root) = ready.trim_end().split_once('\t').unwrap();
    let mut roots = RootCertStore::empty();
    roots
        .add(CertificateDer::from(hex::decode(root).unwrap()))
        .unwrap();
    #[expect(
        deprecated,
        reason = "match the OpenVPN fixture's ring-only TLS backend"
    )]
    let provider = rustls::crypto::ring::default_provider();
    let mut config = ClientConfig::builder_with_provider(Arc::new(provider))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    config.resumption = rustls::client::Resumption::disabled();
    (go, output, address.to_owned(), Arc::new(config))
}

pub(super) fn fixture_tls(config: Arc<ClientConfig>) -> ClientConnection {
    ClientConnection::new(
        config,
        ServerName::try_from("openvpn.fixture.test").unwrap(),
    )
    .unwrap()
}
