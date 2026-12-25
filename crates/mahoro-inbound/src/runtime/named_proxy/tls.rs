mod ech;

use std::borrow::Cow;
use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::sync::{Arc, RwLock};

use crate::jls::JlsService;
use crate::reality::RealityService;
use crate::restls::RestlsService;
use axum_server::tls_rustls::RustlsConfig;
use mahoro_core::config::{
    Hysteria2RealmOptions, JlsListener, RawTls, RealityListener, RestlsListener, TlsMirrorListener,
};
use mahoro_tls::ca::{ClientAuthMode, build_server_config_with_auth};
use mahoro_tls::client::{TlsClient, TlsClientOptions};
use mahoro_tls::quic;
use mahoro_transport::hysteria2::realm::enable_http_alpn;
use quinn_jls::crypto::ServerConfig as QuicCryptoConfig;
use quinn_jls::crypto::rustls::QuicServerConfig;

use crate::tls_files::read_reload_path;
use crate::tls_files::{CertificateReload, watched_path};

type QuicTls = (Arc<dyn QuicCryptoConfig>, Option<CertificateReload>);

pub(super) fn load_quic(
    home: &Path,
    options: &RawTls,
    alpn: &[String],
    allow_0rtt: bool,
) -> Result<QuicTls, String> {
    let mode = ClientAuthMode::from_config(
        &options.client_auth_type,
        !options.client_auth_cert.is_empty(),
    );
    let client_ca = if mode.verifies_chain() && !options.client_auth_cert.is_empty() {
        Pem::from_config(home, &options.client_auth_cert)?
            .read(home)?
            .into_owned()
    } else {
        Vec::new()
    };
    // The optional OpenSSL QUIC adapter has no early packet keys. Keep
    // resumption on rustls for TUIC and TrustTunnel in both build profiles.
    #[cfg(feature = "controller-ech")]
    if !allow_0rtt && !options.ech_key.is_empty() {
        return ech::load_quic(home, options, alpn, mode, client_ca);
    }

    let mut paths = BTreeSet::new();
    let provider = quinn_jls::crypto::rustls::mihomo_quic_provider();
    let (mut config, identity) = if options.certificate.is_empty() && options.private_key.is_empty()
    {
        let config = quic::ephemeral_server_config(alpn, mode, &client_ca, provider)
            .map_err(|error| error.to_string())?;
        (config, None)
    } else {
        let certificate = Pem::from_config(home, &options.certificate)?;
        let private_key = Pem::from_config(home, &options.private_key)?;
        let (config, identity) = quic::server_config(
            &certificate.read(home)?,
            &private_key.read(home)?,
            alpn,
            mode,
            &client_ca,
            provider,
        )
        .map_err(|error| error.to_string())?;
        paths.extend(certificate.watched_path());
        paths.extend(private_key.watched_path());
        (config, Some((identity, certificate, private_key)))
    };
    let ech = if options.ech_key.is_empty() {
        None
    } else {
        let file = Pem::from_config(home, &options.ech_key)?;
        let keys = mahoro_tls::server_ech::ServerEchKeys::from_pem(&file.read(home)?)
            .map_err(|error| error.to_string())?;
        paths.extend(file.watched_path());
        config.ech_keys = Some(Arc::new(keys.clone()));
        Some((keys, file))
    };
    if allow_0rtt {
        config.max_early_data_size = u32::MAX;
    }
    let crypto = QuicServerConfig::try_from(config).map_err(|error| error.to_string())?;
    let home = home.to_owned();
    let reload = watch(paths, move || {
        // A partially written certificate must not prevent an independent
        // ECH key update, and vice versa.
        if let Some((identity, certificate, private_key)) = &identity
            && let (Ok(cert), Ok(key)) = (certificate.read(&home), private_key.read(&home))
        {
            let _ = identity.reload(&cert, &key);
        }
        if let Some((keys, file)) = &ech
            && let Ok(bytes) = file.read(&home)
        {
            let _ = keys.reload(&bytes);
        }
    });
    Ok((Arc::new(crypto), reload))
}

fn realm_identity(certificate: &Pem, key: &Pem, home: &Path) -> Result<(String, String), String> {
    // The reference first tries the pair as inline PEM. If that fails, both
    // values are treated as paths and the loader reports both errors.
    const INVALID_CERT: &str = "tls: failed to find any PEM data in certificate input";
    const INVALID_KEY: &str = "tls: failed to find any PEM data in key input";
    let (Pem::File(certificate), Pem::File(key)) = (certificate, key) else {
        if let (Pem::Inline(certificate), Pem::Inline(key)) = (certificate, key) {
            let text =
                |bytes: &[u8]| String::from_utf8(bytes.to_vec()).map_err(|error| error.to_string());
            return Ok((text(certificate)?, text(key)?));
        }
        return Err("parse certificate failed: certificate and private-key must both be PEM data or file paths".to_owned());
    };
    let read = |path: &Path| {
        let resolved = if cfg!(feature = "android-cmfa") {
            path.to_owned()
        } else {
            mahoro_common::safe_path::SafePath::new(home, path)?.checked_path()?
        };
        std::fs::read_to_string(&resolved).map_err(|error| {
            let operation = if error.kind() == std::io::ErrorKind::IsADirectory {
                "read"
            } else {
                "open"
            };
            crate::tls_files::config_path_error(operation, &resolved, &error).to_string()
        })
    };
    let invalid = |error: &str| {
        format!(
            "parse certificate failed, maybe format error:{INVALID_CERT}, or path error: {error}"
        )
    };
    let certificate = read(certificate).map_err(|error| invalid(&error))?;
    let key = read(key).map_err(|error| invalid(&error))?;
    if !certificate.contains("-----BEGIN ") {
        return Err(invalid(INVALID_CERT));
    }
    if !key.contains("-----BEGIN ") {
        return Err(invalid(INVALID_KEY));
    }
    Ok((certificate, key))
}

pub(super) fn load_realm_client(
    home: &Path,
    options: &Hysteria2RealmOptions,
    roots: Vec<String>,
) -> Result<
    (
        impl Fn() -> TlsClient + Send + Sync + use<>,
        Option<CertificateReload>,
    ),
    String,
> {
    let nonempty = |value: &String| (!value.is_empty()).then(|| value.clone());
    let mut tls = TlsClientOptions {
        server_name: nonempty(&options.sni),
        certificate_name: nonempty(&options.certificate_name),
        alpn: options.alpn.clone(),
        skip_cert_verify: options.skip_cert_verify,
        fingerprint: mahoro_tls::ca::configured_fingerprint(&options.fingerprint)?,
        custom_ca_pems: roots,
        ..Default::default()
    };
    enable_http_alpn(&mut tls);
    let identity = match (
        options.certificate.is_empty(),
        options.private_key.is_empty(),
    ) {
        (true, true) => None,
        _ => Some((
            Pem::from_config(home, &options.certificate)?,
            Pem::from_config(home, &options.private_key)?,
        )),
    };
    let paths = identity
        .iter()
        .flat_map(|(cert, key)| [cert.watched_path(), key.watched_path()])
        .flatten()
        .collect();
    let home = home.to_owned();
    let load = move || {
        let mut tls = tls.clone();
        if let Some((certificate, key)) = &identity {
            let (certificate, key) = realm_identity(certificate, key, &home)?;
            tls.client_cert_pem = Some(certificate);
            tls.client_key_pem = Some(key);
        }
        TlsClient::new(&tls).map_err(|error| error.to_string())
    };
    let current = Arc::new(RwLock::new(load()?));
    let update = current.clone();
    let reload = watch(paths, move || {
        if let Ok(tls) = load() {
            *update.write().expect("Realm control TLS lock") = tls;
        }
    });
    Ok((
        move || current.read().expect("Realm control TLS lock").clone(),
        reload,
    ))
}

#[derive(Clone)]
pub(super) enum Acceptor {
    Rustls(RustlsConfig),
    Jls(Arc<JlsService>),
    Reality(Arc<RealityService>),
    Restls(Arc<RestlsService>),
    TlsMirror(Arc<TlsMirrorListener>),
    Ech(crate::tls_ech::EchAcceptor),
}

pub(super) struct ProxyTls {
    pub(super) acceptor: Acceptor,
    _reload: Option<CertificateReload>,
}

#[derive(Clone, Copy)]
pub(super) struct HttpProtocols {
    pub websocket: bool,
    pub grpc: bool,
    pub mekya: bool,
    pub xhttp: bool,
    pub naive: bool,
}

impl HttpProtocols {
    fn alpn(self) -> Vec<Vec<u8>> {
        // XHTTP prepends HTTP/1.1 when the listener initially advertises only Gun's h2.
        if self.xhttp && self.grpc && !self.websocket {
            return vec![b"http/1.1".to_vec(), b"h2".to_vec()];
        }
        let both = self.mekya || self.xhttp || self.naive;
        match (self.grpc || both, self.websocket || both) {
            (true, true) => vec![b"h2".to_vec(), b"http/1.1".to_vec()],
            (true, false) => vec![b"h2".to_vec()],
            (false, true) => vec![b"http/1.1".to_vec()],
            (false, false) => Vec::new(),
        }
    }

    #[cfg(feature = "controller-ech")]
    fn alpn_wire(self) -> Option<&'static [u8]> {
        if self.xhttp && self.grpc && !self.websocket {
            return Some(b"\x08http/1.1\x02h2");
        }
        let both = self.mekya || self.xhttp || self.naive;
        match (self.grpc || both, self.websocket || both) {
            (true, true) => Some(b"\x02h2\x08http/1.1"),
            (true, false) => Some(b"\x02h2"),
            (false, true) => Some(b"\x08http/1.1"),
            (false, false) => None,
        }
    }
}

/// Validates NaiveProxy TLS, mTLS, ECH, and QUIC prerequisites matching `listener/naive/server.go`.
/// Returns `Ok(true)` when TLS certificates are configured, `Ok(false)` for cleartext TCP.
pub(super) fn validate_naive_tls(
    home: &Path,
    options: &RawTls,
    listen_udp: bool,
) -> Result<bool, String> {
    let has_cert = !options.certificate.is_empty();
    let has_key = !options.private_key.is_empty();
    if has_cert != has_key {
        return Err("naive: certificate and private-key must be set together".to_owned());
    }
    if !has_cert
        && (!options.ech_key.is_empty()
            || !options.client_auth_type.is_empty()
            || !options.client_auth_cert.is_empty())
    {
        return Err("naive: ECH and client authentication require TLS".to_owned());
    }
    if !options.client_auth_type.is_empty()
        && !matches!(
            options.client_auth_type.as_str(),
            "request" | "require-any" | "verify-if-given" | "require-and-verify"
        )
    {
        return Err(format!(
            "naive: invalid client-auth-type {:?}",
            options.client_auth_type
        ));
    }
    let mode = ClientAuthMode::from_config(
        &options.client_auth_type,
        !options.client_auth_cert.is_empty(),
    );
    if mode.verifies_chain() {
        if options.client_auth_cert.is_empty() {
            return Err(
                "naive: client-auth-cert is required for client certificate verification"
                    .to_owned(),
            );
        }
        let ca_pem = Pem::from_config(home, &options.client_auth_cert)?;
        let ca_bytes = ca_pem.read(home)?;
        if !mahoro_tls::ca::pem_has_certificates(&ca_bytes) {
            return Err("naive: client-auth-cert contains no certificates".to_owned());
        }
    }
    if listen_udp && !has_cert {
        return Err("naive: QUIC requires a certificate and private-key".to_owned());
    }
    Ok(has_cert)
}

impl ProxyTls {
    pub(super) fn tlsmirror(options: &TlsMirrorListener) -> Self {
        Self {
            acceptor: Acceptor::TlsMirror(Arc::new(options.clone())),
            _reload: None,
        }
    }

    pub(super) fn restls(options: &RestlsListener) -> Self {
        Self {
            acceptor: Acceptor::Restls(Arc::new(RestlsService::new(options))),
            _reload: None,
        }
    }

    pub(super) fn jls(options: &JlsListener) -> Result<Self, String> {
        Ok(Self {
            acceptor: Acceptor::Jls(Arc::new(JlsService::new(options)?)),
            _reload: None,
        })
    }

    pub(super) fn reality(options: &RealityListener) -> Result<Self, String> {
        Ok(Self {
            acceptor: Acceptor::Reality(Arc::new(RealityService::new(options)?)),
            _reload: None,
        })
    }

    pub(super) fn load(
        home: &Path,
        options: &RawTls,
        protocols: HttpProtocols,
    ) -> Result<Option<Self>, String> {
        let mode = ClientAuthMode::from_config(
            &options.client_auth_type,
            !options.client_auth_cert.is_empty(),
        );
        let client_ca = if mode.verifies_chain() {
            Pem::from_config(home, &options.client_auth_cert)?
                .read(home)?
                .into_owned()
        } else {
            Vec::new()
        };
        if options.certificate.is_empty() || options.private_key.is_empty() {
            return Ok(None);
        }
        let certificate = Pem::from_config(home, &options.certificate)?;
        let private_key = Pem::from_config(home, &options.private_key)?;
        if matches!(certificate, Pem::File(_)) != matches!(private_key, Pem::File(_)) {
            return Err(
                "certificate and private key must both be PEM data or file paths".to_owned(),
            );
        }
        let source = IdentitySource {
            home: home.to_owned(),
            certificate,
            private_key,
            client_ca,
            mode,
            protocols,
        };
        if !options.ech_key.is_empty() {
            return ech::load(source, &options.ech_key).map(Some);
        }

        let config = source.rustls_config()?;
        let current = config.clone();
        let reload = watch(source.paths().collect(), move || {
            if let Ok(replacement) = source.rustls_config() {
                current.reload_from_config(replacement.get_inner());
            }
        });
        Ok(Some(Self {
            acceptor: Acceptor::Rustls(config),
            _reload: reload,
        }))
    }
}

enum Pem {
    Inline(Vec<u8>),
    File(PathBuf),
}

impl Pem {
    fn from_config(home: &Path, value: &str) -> Result<Self, String> {
        if value
            .lines()
            .any(|line| line.trim_start().starts_with("-----BEGIN "))
        {
            Ok(Self::Inline(value.as_bytes().to_vec()))
        } else {
            std::path::absolute(home.join(value))
                .map(Self::File)
                .map_err(|error| error.to_string())
        }
    }

    fn read(&self, home: &Path) -> Result<Cow<'_, [u8]>, String> {
        match self {
            Self::Inline(bytes) => Ok(Cow::Borrowed(bytes)),
            Self::File(path) => read_pem(home, path).map(Cow::Owned),
        }
    }

    fn watched_path(&self) -> Option<PathBuf> {
        match self {
            Self::Inline(_) => None,
            Self::File(path) => watched_path(path),
        }
    }
}

struct IdentitySource {
    home: PathBuf,
    certificate: Pem,
    private_key: Pem,
    client_ca: Vec<u8>,
    mode: ClientAuthMode,
    protocols: HttpProtocols,
}

impl IdentitySource {
    fn paths(&self) -> impl Iterator<Item = PathBuf> {
        [
            self.certificate.watched_path(),
            self.private_key.watched_path(),
        ]
        .into_iter()
        .flatten()
    }

    fn rustls_config(&self) -> Result<RustlsConfig, String> {
        build_server_config_with_auth(
            &self.certificate.read(&self.home)?,
            &self.private_key.read(&self.home)?,
            self.protocols.alpn(),
            self.mode,
            &self.client_ca,
        )
        .map(RustlsConfig::from_config)
        .map_err(|error| error.to_string())
    }
}

fn watch(
    paths: BTreeSet<PathBuf>,
    reload: impl Fn() + Send + Sync + 'static,
) -> Option<CertificateReload> {
    match CertificateReload::watch(paths, reload) {
        Ok(reload) => reload,
        Err(error) => {
            daemon_error!("watch named proxy TLS files: {error}");
            None
        }
    }
}

fn read_pem(home: &Path, path: &Path) -> Result<Vec<u8>, String> {
    let skip_safe_path = cfg!(feature = "android-cmfa")
        || std::env::var("SKIP_SAFE_PATH_CHECK").is_ok_and(|value| {
            matches!(value.as_str(), "1" | "t" | "T" | "true" | "TRUE" | "True")
        });
    if skip_safe_path {
        std::fs::read(path).map_err(|error| error.to_string())
    } else {
        read_reload_path(home, path)
    }
}
