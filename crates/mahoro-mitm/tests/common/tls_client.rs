use std::sync::Arc;

use mahoro_mitm::ca::RootCa;
use mahoro_tls::ca::default_crypto_provider;
use rustls::{ClientConfig, RootCertStore};
use tokio_rustls::TlsConnector;

pub(super) fn client_connector_trusting(ca: &RootCa, alpn: Vec<Vec<u8>>) -> TlsConnector {
    let mut roots = RootCertStore::empty();
    roots.add(ca.cert_der().to_vec().into()).unwrap();
    let mut cfg = ClientConfig::builder_with_provider(default_crypto_provider())
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    cfg.alpn_protocols = alpn;
    TlsConnector::from(Arc::new(cfg))
}
