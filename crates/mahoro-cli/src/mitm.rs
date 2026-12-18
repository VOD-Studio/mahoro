//! CLI Root CA generator and live daemon Root CA lifecycle with hot-reload.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use mahoro_core::config::{
    DEFAULT_HTTP_ENGINE_MAX_BODY_SIZE, RawConfig, RawMitm, ValidatedCapture, ValidatedHttpEngine,
    ValidatedMitm, compile_mitm_rules, validate_capture,
};
use mahoro_core::mitm::{
    CaptureInterceptor, CaptureStore, HttpEngineRuntime, MitmRules, MitmRuntime,
};
use mahoro_core::tunnel::Tunnel;
use mahoro_mitm::ca::{
    DEFAULT_CA_CERT_FILENAME, DEFAULT_CA_KEY_FILENAME, PemSource, RootCa, RootCaStore,
};
use mahoro_mitm::interceptor::{Interceptor, InterceptorChain, NoopInterceptor};
use mahoro_mitm::matcher::HostPortMatcher;

use crate::log_line;
use crate::tls_files::{CertificateReload, watched_path};

const GENERATE_USAGE: &str =
    "Using: generate mitm-ca [-d <dir>] [--cert <path>] [--key <path>] [--force]";

/// Runs `mahoro generate mitm-ca`.
pub(crate) fn run_generate_cli(args: &[String]) -> Result<(), (u8, String)> {
    let mut dir = PathBuf::from(".");
    let mut cert: Option<PathBuf> = None;
    let mut key: Option<PathBuf> = None;
    let mut force = false;

    let mut iter = args.iter();
    while let Some(arg) = iter.next() {
        let (flag, inline) = match arg.split_once('=') {
            Some((left, right)) if left.starts_with('-') => (left, Some(right)),
            _ => (arg.as_str(), None),
        };
        let mut take_value = |name: &str| -> Result<PathBuf, (u8, String)> {
            let value = inline
                .map(str::to_owned)
                .or_else(|| iter.next().cloned())
                .ok_or_else(|| {
                    (
                        2,
                        format!("flag needs an argument: {name}\n{GENERATE_USAGE}"),
                    )
                })?;
            if value.is_empty() {
                return Err((
                    2,
                    format!("flag requires a non-empty path: {name}\n{GENERATE_USAGE}"),
                ));
            }
            Ok(PathBuf::from(value))
        };
        match flag {
            "-h" | "--help" => {
                println!("{GENERATE_USAGE}");
                return Ok(());
            }
            "-f" | "--force" if inline.is_none() => force = true,
            "-d" | "--dir" => dir = take_value(flag)?,
            "-c" | "--cert" => cert = Some(take_value(flag)?),
            "-k" | "--key" => key = Some(take_value(flag)?),
            other => {
                return Err((2, format!("unexpected argument: {other}\n{GENERATE_USAGE}")));
            }
        }
    }

    let cert_path = cert.unwrap_or_else(|| dir.join(DEFAULT_CA_CERT_FILENAME));
    let key_path = key.unwrap_or_else(|| dir.join(DEFAULT_CA_KEY_FILENAME));
    if cert_path == key_path {
        return Err((
            2,
            format!("--cert and --key must point to different files\n{GENERATE_USAGE}"),
        ));
    }

    let ca = RootCa::generate().map_err(|error| (1, format!("generate Root CA: {error}")))?;
    ca.write_to_files(&cert_path, &key_path, force)
        .map_err(|error| (1, format!("write Root CA: {error}")))?;

    println!("Certificate: {}", cert_path.display());
    println!("PrivateKey: {}", key_path.display());
    println!("CommonName: {}", ca.common_name());
    println!("SHA256: {}", ca.fingerprint_sha256());
    Ok(())
}

struct LoadedIdentity {
    cert: PemSource,
    key: PemSource,
    ca: RootCa,
    generated: bool,
}

impl LoadedIdentity {
    fn load(home: &Path, raw: &RawMitm) -> Result<Self, String> {
        if raw.ca_cert.is_empty() && raw.ca_key.is_empty() {
            let cert_path = std::path::absolute(home.join(DEFAULT_CA_CERT_FILENAME))
                .unwrap_or_else(|_| home.join(DEFAULT_CA_CERT_FILENAME));
            let key_path = std::path::absolute(home.join(DEFAULT_CA_KEY_FILENAME))
                .unwrap_or_else(|_| home.join(DEFAULT_CA_KEY_FILENAME));
            let (ca, generated) = RootCa::load_or_generate(&cert_path, &key_path)
                .map_err(|error| format!("mitm: {error}"))?;
            return Ok(Self {
                cert: PemSource::File(cert_path),
                key: PemSource::File(key_path),
                ca,
                generated,
            });
        }
        let cert = PemSource::from_config(home, &raw.ca_cert)
            .map_err(|error| format!("mitm: ca-cert: {error}"))?;
        let key = PemSource::from_config(home, &raw.ca_key)
            .map_err(|error| format!("mitm: ca-key: {error}"))?;
        let ca = RootCa::from_sources(&cert, &key).map_err(|error| format!("mitm: {error}"))?;
        Ok(Self {
            cert,
            key,
            ca,
            generated: false,
        })
    }

    fn watched_paths(&self) -> BTreeSet<PathBuf> {
        [self.cert.file_path(), self.key.file_path()]
            .into_iter()
            .flatten()
            .filter_map(watched_path)
            .collect()
    }
}

fn display_source(source: &PemSource) -> String {
    match source {
        PemSource::Inline(_) => "<inline>".to_owned(),
        PemSource::File(path) => path.display().to_string(),
    }
}

struct ActiveMitm {
    store: Arc<RootCaStore>,
    cert: PemSource,
    key: PemSource,
    _reload: Option<CertificateReload>,
}

/// Manages the daemon's active MITM Root CA store and file-change watcher.
#[derive(Default)]
pub(crate) struct MitmSlot {
    active: Option<ActiveMitm>,
}

impl MitmSlot {
    /// Loads (or auto-generates) the Root CA and starts watching path-backed files when enabled.
    pub(crate) async fn update(&mut self, home: &Path, raw: &RawMitm) -> Result<(), String> {
        if !raw.enable {
            self.active = None;
            return Ok(());
        }
        let home = home.to_owned();
        let raw = raw.clone();
        let loaded = tokio::task::spawn_blocking(move || LoadedIdentity::load(&home, &raw))
            .await
            .map_err(|error| error.to_string())??;

        let paths = loaded.watched_paths();
        let LoadedIdentity {
            cert,
            key,
            ca,
            generated,
        } = loaded;
        let ca = Arc::new(ca);
        if let Some(active) = &self.active
            && active.cert == cert
            && active.key == key
        {
            if let Some(snapshot) = active.store.replace(ca) {
                log_line(
                    "info",
                    &format!(
                        "MITM Root CA reloaded: sha256={} generation={}",
                        snapshot.ca.fingerprint_sha256(),
                        snapshot.generation
                    ),
                );
            }
            return Ok(());
        }

        if generated {
            log_line(
                "info",
                &format!(
                    "MITM Root CA generated: cert={} key={} sha256={}",
                    display_source(&cert),
                    display_source(&key),
                    ca.fingerprint_sha256()
                ),
            );
        } else {
            log_line(
                "info",
                &format!(
                    "MITM Root CA loaded: cert={} sha256={}",
                    display_source(&cert),
                    ca.fingerprint_sha256()
                ),
            );
        }

        let store = Arc::new(RootCaStore::new(ca));
        let watch_store = store.clone();
        let watch_cert = cert.clone();
        let watch_key = key.clone();
        let reload = match CertificateReload::watch(paths, move || {
            match RootCa::from_sources(&watch_cert, &watch_key) {
                Ok(candidate) => {
                    if let Some(snapshot) = watch_store.replace(Arc::new(candidate)) {
                        log_line(
                            "info",
                            &format!(
                                "MITM Root CA reloaded: sha256={} generation={}",
                                snapshot.ca.fingerprint_sha256(),
                                snapshot.generation
                            ),
                        );
                    }
                }
                Err(error) => {
                    log_line("warning", &format!("MITM Root CA reload skipped: {error}"));
                }
            }
        }) {
            Ok(reload) => reload,
            Err(error) => {
                log_line(
                    "warning",
                    &format!("watch MITM Root CA key pair failed: {error}"),
                );
                None
            }
        };

        self.active = Some(ActiveMitm {
            store,
            cert,
            key,
            _reload: reload,
        });
        Ok(())
    }

    /// Updates the Root CA lifecycle and attaches (or clears) [`MitmRuntime`],
    /// [`HttpEngineRuntime`], [`MitmRules`], and [`CaptureStore`] on `tunnel`.
    #[allow(clippy::too_many_arguments)]
    pub(crate) async fn configure_tunnel(
        &mut self,
        home: &Path,
        raw: &RawConfig,
        validated_mitm: Option<&ValidatedMitm>,
        validated_http_engine: Option<&ValidatedHttpEngine>,
        validated_rules: Option<&Arc<MitmRules>>,
        validated_capture: Option<&ValidatedCapture>,
        tunnel: &Arc<Tunnel>,
    ) -> Result<Option<Arc<MitmRuntime>>, String> {
        let default_max_body = validated_http_engine
            .map_or(raw.http_engine.max_body_size, |he| he.max_body_size)
            .max(1);
        let rules: Option<Arc<MitmRules>> = match validated_rules {
            Some(existing) => Some(Arc::clone(existing)),
            None => compile_mitm_rules(
                &raw.rewrite,
                &raw.map_local,
                if raw.http_engine.enable {
                    default_max_body
                } else {
                    DEFAULT_HTTP_ENGINE_MAX_BODY_SIZE
                },
                Some(home),
            )
            .map_err(|error| error.to_string())?,
        };
        let capture_store: Option<Arc<CaptureStore>> = if raw.capture.enable {
            let cap_cfg = match validated_capture {
                Some(validated) => validated.config.clone(),
                None => validate_capture(&raw.capture)
                    .map_err(|error| error.to_string())?
                    .map(|v| v.config)
                    .ok_or_else(|| "capture: configuration unavailable".to_owned())?,
            };
            Some(Arc::new(CaptureStore::new(cap_cfg)))
        } else {
            None
        };
        let interceptor: Arc<dyn Interceptor> = match (&rules, &capture_store) {
            (Some(bundle), cap) => bundle.build_interceptor_with_capture(cap.clone()),
            (None, Some(store)) => Arc::new(
                InterceptorChain::new()
                    .with_observer(Arc::new(CaptureInterceptor::new(Arc::clone(store)))),
            ),
            (None, None) => Arc::new(NoopInterceptor),
        };

        self.update(home, &raw.mitm).await?;

        let mitm_runtime = if raw.mitm.enable {
            let store = self
                .store()
                .ok_or_else(|| "mitm: Root CA store unavailable".to_owned())?;
            let matcher = match validated_mitm {
                Some(validated) => Arc::clone(&validated.matcher),
                None => Arc::new(
                    HostPortMatcher::new(&raw.mitm.hostname, &raw.mitm.ports)
                        .map_err(|error| format!("mitm: {error}"))?,
                ),
            };
            let runtime = Arc::new(
                MitmRuntime::from_config(raw, matcher, store, tunnel, Arc::clone(&interceptor))
                    .map_err(|error| format!("mitm: {error}"))?,
            );
            tunnel.set_mitm_runtime(Some(Arc::clone(&runtime)));
            Some(runtime)
        } else {
            tunnel.set_mitm_runtime(None);
            None
        };

        if raw.http_engine.enable {
            let (matcher, max_body_size) = match validated_http_engine {
                Some(validated) => (Arc::clone(&validated.matcher), validated.max_body_size),
                None => {
                    let matcher =
                        HostPortMatcher::new(&raw.http_engine.hostname, &raw.http_engine.ports)
                            .map_err(|error| format!("http-engine: {error}"))?;
                    (Arc::new(matcher), raw.http_engine.max_body_size)
                }
            };
            let http_rt = match &mitm_runtime {
                Some(rt) => HttpEngineRuntime::with_shared_engine(
                    matcher,
                    Arc::clone(rt.engine.http_engine()),
                    max_body_size,
                ),
                None => {
                    HttpEngineRuntime::from_config(raw, matcher, tunnel, interceptor, max_body_size)
                        .map_err(|error| format!("http-engine: {error}"))?
                }
            };
            tunnel.set_http_engine_runtime(Some(Arc::new(http_rt)));
        } else {
            tunnel.set_http_engine_runtime(None);
        }

        tunnel.set_mitm_rules(rules);
        tunnel.set_capture_store(capture_store);
        Ok(mitm_runtime)
    }

    /// Returns the active reload-safe Root CA store for downstream Leaf Certificate issuers.
    pub(crate) fn store(&self) -> Option<Arc<RootCaStore>> {
        self.active.as_ref().map(|active| active.store.clone())
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::*;

    #[tokio::test]
    async fn auto_generates_once_and_hot_reloads_when_replaced_on_disk() {
        let home = tempfile::tempdir().unwrap();
        let raw = RawMitm {
            enable: true,
            ..RawMitm::default()
        };

        let mut slot = MitmSlot::default();
        slot.update(home.path(), &raw).await.unwrap();
        let store = slot.store().expect("active store");
        let first_fp = store.current().ca.fingerprint_sha256().to_owned();
        assert_eq!(store.generation(), 1);
        assert!(home.path().join(DEFAULT_CA_CERT_FILENAME).is_file());
        assert!(home.path().join(DEFAULT_CA_KEY_FILENAME).is_file());

        // Second start loads the existing CA without regenerating.
        let mut second = MitmSlot::default();
        second.update(home.path(), &raw).await.unwrap();
        assert_eq!(
            second.store().unwrap().current().ca.fingerprint_sha256(),
            first_fp
        );

        // Replacing CA files on disk triggers hot-reload and increments generation.
        let mut rx = store.subscribe();
        let replacement = RootCa::generate().unwrap();
        let replacement_fp = replacement.fingerprint_sha256().to_owned();
        replacement
            .write_to_files(
                &home.path().join(DEFAULT_CA_CERT_FILENAME),
                &home.path().join(DEFAULT_CA_KEY_FILENAME),
                true,
            )
            .unwrap();

        tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                rx.changed().await.unwrap();
                let snap = rx.borrow_and_update().clone();
                if snap.ca.fingerprint_sha256() == replacement_fp {
                    assert!(snap.generation >= 2);
                    break;
                }
            }
        })
        .await
        .expect("Root CA hot-reloaded within 5s");
    }

    #[tokio::test]
    async fn disabling_mitm_clears_active_store() {
        let home = tempfile::tempdir().unwrap();
        let mut slot = MitmSlot::default();
        slot.update(
            home.path(),
            &RawMitm {
                enable: true,
                ..RawMitm::default()
            },
        )
        .await
        .unwrap();
        assert!(slot.store().is_some());

        slot.update(home.path(), &RawMitm::default()).await.unwrap();
        assert!(slot.store().is_none());
    }
}
