use std::sync::Mutex;

use mahoro_tls::openssl_ech::{ServerEchKeys, ServerIdentity, proxy_server_context};

use super::{Acceptor, IdentitySource, Pem, ProxyTls, watch};
use crate::tls_ech::EchAcceptor;

pub(super) fn load(source: IdentitySource, ech_key: &str) -> Result<ProxyTls, String> {
    let key_file = Pem::from_config(&source.home, ech_key)?;
    let read_keys = |key_file: &Pem, source: &IdentitySource| {
        ServerEchKeys::from_pem(&key_file.read(&source.home)?).map_err(|error| error.to_string())
    };
    let read_identity = |source: &IdentitySource| {
        ServerIdentity::from_pem(
            &source.certificate.read(&source.home)?,
            &source.private_key.read(&source.home)?,
        )
        .map_err(|error| error.to_string())
    };
    let context = |source: &IdentitySource, identity: &ServerIdentity, keys: &ServerEchKeys| {
        proxy_server_context(
            identity,
            keys,
            source.mode,
            &source.client_ca,
            source.protocols.alpn_wire(),
        )
    };

    let identity = read_identity(&source)?;
    let keys = read_keys(&key_file, &source)?;
    let acceptor = EchAcceptor::new(
        context(&source, &identity, &keys).map_err(|error| error.to_string())?,
        None,
    );
    let current = acceptor.clone();
    let paths = source.paths().chain(key_file.watched_path()).collect();
    let active = Mutex::new((identity, keys));
    let reload = watch(paths, move || {
        let mut active = active.lock().unwrap_or_else(|error| error.into_inner());
        if let Ok(identity) = read_identity(&source)
            && let Ok(replacement) = context(&source, &identity, &active.1)
        {
            current.replace_context(replacement);
            active.0 = identity;
        }
        if let Ok(keys) = read_keys(&key_file, &source)
            && let Ok(replacement) = context(&source, &active.0, &keys)
        {
            current.replace_context(replacement);
            active.1 = keys;
        }
    });
    Ok(ProxyTls {
        acceptor: Acceptor::Ech(acceptor),
        _reload: reload,
    })
}
