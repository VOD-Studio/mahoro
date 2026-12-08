use std::path::{Path, PathBuf};

use axum_server::tls_rustls::RustlsConfig;
use mahoro_core::config::RawTls;
use mahoro_tls::ca::{ClientAuthMode, build_server_config_with_auth};

use crate::executor::read_reload_path;
use crate::tls_files::{CertificateReload, watched_path};

pub(super) struct HttpTls {
    pub(super) config: RustlsConfig,
    _reload: Option<CertificateReload>,
}

impl HttpTls {
    pub(super) fn load(home: &Path, options: &RawTls) -> Result<Option<Self>, String> {
        let mode = ClientAuthMode::from_config(
            &options.client_auth_type,
            !options.client_auth_cert.is_empty(),
        );
        let client_ca = if mode.verifies_chain() {
            if is_inline(&options.client_auth_cert) {
                options.client_auth_cert.as_bytes().to_vec()
            } else {
                read_pem(home, &absolute_path(home, &options.client_auth_cert)?)?
            }
        } else {
            Vec::new()
        };
        let certificate = &options.certificate;
        let private_key = &options.private_key;
        if certificate.is_empty() || private_key.is_empty() {
            return Ok(None);
        }
        match (is_inline(certificate), is_inline(private_key)) {
            (true, true) => Ok(Some(Self {
                config: server_config(
                    certificate.as_bytes(),
                    private_key.as_bytes(),
                    mode,
                    &client_ca,
                )?,
                _reload: None,
            })),
            (false, false) => {
                let pair = KeyFiles {
                    home: home.to_owned(),
                    certificate: absolute_path(home, certificate)?,
                    private_key: absolute_path(home, private_key)?,
                    client_ca,
                    mode,
                };
                let config = pair.load()?;
                let paths = [&pair.certificate, &pair.private_key]
                    .into_iter()
                    .filter_map(|path| watched_path(path))
                    .collect();
                let current = config.clone();
                let reload = match CertificateReload::watch(paths, move || {
                    if let Ok(replacement) = pair.load() {
                        current.reload_from_config(replacement.get_inner());
                    }
                }) {
                    Ok(reload) => reload,
                    Err(error) => {
                        eprintln!("watch named HTTP certificate and key: {error}");
                        None
                    }
                };
                Ok(Some(Self {
                    config,
                    _reload: reload,
                }))
            }
            _ => Err("certificate and private key must both be PEM data or file paths".to_owned()),
        }
    }
}

struct KeyFiles {
    home: PathBuf,
    certificate: PathBuf,
    private_key: PathBuf,
    client_ca: Vec<u8>,
    mode: ClientAuthMode,
}

impl KeyFiles {
    fn load(&self) -> Result<RustlsConfig, String> {
        server_config(
            &read_pem(&self.home, &self.certificate)?,
            &read_pem(&self.home, &self.private_key)?,
            self.mode,
            &self.client_ca,
        )
    }
}

fn server_config(
    certificate: &[u8],
    private_key: &[u8],
    mode: ClientAuthMode,
    client_ca: &[u8],
) -> Result<RustlsConfig, String> {
    build_server_config_with_auth(certificate, private_key, Vec::new(), mode, client_ca)
        .map(RustlsConfig::from_config)
        .map_err(|error| error.to_string())
}

fn is_inline(value: &str) -> bool {
    value
        .lines()
        .any(|line| line.trim_start().starts_with("-----BEGIN "))
}

fn absolute_path(home: &Path, value: &str) -> Result<PathBuf, String> {
    std::path::absolute(home.join(value)).map_err(|error| error.to_string())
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
