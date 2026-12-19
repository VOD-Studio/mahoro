use std::sync::Mutex;

use crate::tls_ech::backend::{ServerEchKeys, ServerIdentity, proxy_server_context};

use super::{Acceptor, IdentitySource, Pem, ProxyTls};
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
            #[cfg(feature = "controller-ech")]
            source.protocols.alpn_wire(),
            #[cfg(not(feature = "controller-ech"))]
            source.protocols.alpn(),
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
    let reload = super::watch(paths, move || {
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

#[cfg(feature = "controller-ech")]
pub(super) fn load_quic(
    home: &std::path::Path,
    options: &mahoro_core::config::RawTls,
    alpn: &[String],
    mode: mahoro_tls::ca::ClientAuthMode,
    client_ca: Vec<u8>,
) -> Result<super::QuicTls, String> {
    use mahoro_tls::openssl_ech::quic_server_context;
    use mahoro_tls::openssl_quic::OpenSslQuicServer;
    use std::sync::Arc;

    let home = home.to_owned();
    let alpn = alpn.to_vec();
    let files = if options.certificate.is_empty() && options.private_key.is_empty() {
        None
    } else {
        Some((
            Pem::from_config(&home, &options.certificate)?,
            Pem::from_config(&home, &options.private_key)?,
        ))
    };
    let keys = Pem::from_config(&home, &options.ech_key)?;
    let paths = files
        .iter()
        .flat_map(|(cert, private)| [cert.watched_path(), private.watched_path()])
        .flatten()
        .chain(keys.watched_path())
        .collect();
    let has_identity = files.is_some();
    let read_identity = |files: &Option<(Pem, Pem)>, home: &std::path::Path| {
        match files {
            Some((cert, key)) => ServerIdentity::from_pem(&cert.read(home)?, &key.read(home)?),
            None => ServerIdentity::ephemeral(),
        }
        .map_err(|error| error.to_string())
    };
    let read_keys = |keys: &Pem, home: &std::path::Path| {
        ServerEchKeys::from_pem(&keys.read(home)?).map_err(|error| error.to_string())
    };
    let context = move |identity: &ServerIdentity, keys: &ServerEchKeys| {
        quic_server_context(identity, keys, mode, &client_ca, alpn.clone())
            .map_err(|error| error.to_string())
    };
    let identity = read_identity(&files, &home)?;
    let current_keys = read_keys(&keys, &home)?;
    let server = Arc::new(
        OpenSslQuicServer::new(context(&identity, &current_keys)?)
            .map_err(|error| error.to_string())?,
    );
    let active = Mutex::new((identity, current_keys));
    let current = server.clone();
    let reload = super::watch(paths, move || {
        let mut active = active.lock().unwrap_or_else(|error| error.into_inner());
        if has_identity
            && let Ok(identity) = read_identity(&files, &home)
            && let Ok(next) = context(&identity, &active.1)
        {
            current.replace_context(next);
            active.0 = identity;
        }
        if let Ok(keys) = read_keys(&keys, &home)
            && let Ok(next) = context(&active.0, &keys)
        {
            current.replace_context(next);
            active.1 = keys;
        }
    });
    Ok((server, reload))
}
