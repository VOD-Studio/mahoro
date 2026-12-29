//! CLI Root CA generator and live daemon Root CA lifecycle with hot-reload.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use mahoro_core::cache::CacheStore;
use mahoro_core::config::{
    DEFAULT_HTTP_ENGINE_MAX_BODY_SIZE, RawMitm, ValidatedConfig, compile_mitm_rules,
    validate_capture,
};
use mahoro_core::mitm::{
    CaptureInterceptor, CaptureStore, HttpEngineRuntime, MitmRules, MitmRuntime,
};
#[cfg(feature = "mitm-script")]
use mahoro_core::script::{
    LifecycleEvent, MitmAssetPolicy, ModuleFormat, ScriptManager, compile_module,
    resolve_modules_and_scripts,
};
use mahoro_core::tunnel::Tunnel;
use mahoro_mitm::ca::{
    DEFAULT_CA_CERT_FILENAME, DEFAULT_CA_KEY_FILENAME, P12Source, PemSource, RootCa, RootCaStore,
};
use mahoro_mitm::interceptor::{Interceptor, InterceptorChain, NoopInterceptor};
use mahoro_mitm::matcher::HostPortMatcher;

use crate::log_line;
use crate::tls_files::{CertificateReload, watched_path};

const GENERATE_USAGE: &str =
    "Using: generate mitm-ca [-d <dir>] [--cert <path>] [--key <path>] [--force]";

/// Usage string for `mahoro module inspect`.
#[cfg(feature = "mitm-script")]
const MODULE_INSPECT_USAGE: &str =
    "Usage: mahoro module inspect <path> [--format sgmodule|plugin|stash] [--arg key=value]";

/// Runs `mahoro module inspect <path> [--format ...] [--arg k=v]` completely offline.
#[cfg(feature = "mitm-script")]
pub(crate) fn run_module_cli(args: &[String]) -> Result<(), (u8, String)> {
    let Some((sub, rest)) = args.split_first() else {
        return Err((2, MODULE_INSPECT_USAGE.to_owned()));
    };
    if sub == "-h" || sub == "--help" {
        println!("{MODULE_INSPECT_USAGE}");
        return Ok(());
    }
    if sub != "inspect" {
        return Err((
            2,
            format!("unknown `module` subcommand {sub:?}\n{MODULE_INSPECT_USAGE}"),
        ));
    }

    let mut path: Option<PathBuf> = None;
    let mut format: Option<ModuleFormat> = None;
    let mut user_args = std::collections::BTreeMap::new();
    let mut iter = rest.iter();
    while let Some(arg) = iter.next() {
        let (flag, inline) = match arg.split_once('=') {
            Some((left, right)) if left.starts_with('-') => (left, Some(right)),
            _ => (arg.as_str(), None),
        };
        let mut take_str = |name: &str| -> Result<String, (u8, String)> {
            inline
                .map(str::to_owned)
                .or_else(|| iter.next().cloned())
                .filter(|v| !v.is_empty())
                .ok_or_else(|| {
                    (
                        2,
                        format!("flag needs an argument: {name}\n{MODULE_INSPECT_USAGE}"),
                    )
                })
        };
        match flag {
            "-h" | "--help" => {
                println!("{MODULE_INSPECT_USAGE}");
                return Ok(());
            }
            "--format" | "-f" => {
                let raw = take_str(flag)?;
                let parsed = ModuleFormat::parse(&raw).map_err(|e| (2, e))?;
                format = Some(parsed);
            }
            "--arg" | "-a" => {
                let pair = take_str(flag)?;
                let Some((k, v)) = pair.split_once('=') else {
                    return Err((2, format!("invalid --arg {pair:?}: expected key=value")));
                };
                user_args.insert(k.trim().to_owned(), v.to_owned());
            }
            other if other.starts_with('-') => {
                return Err((
                    2,
                    format!("unknown option `{other}`\n{MODULE_INSPECT_USAGE}"),
                ));
            }
            positional => {
                if path.is_some() {
                    return Err((
                        2,
                        format!("unexpected extra argument `{positional}`\n{MODULE_INSPECT_USAGE}"),
                    ));
                }
                path = Some(PathBuf::from(positional));
            }
        }
    }

    let Some(file_path) = path else {
        return Err((2, MODULE_INSPECT_USAGE.to_owned()));
    };
    let content = std::fs::read_to_string(&file_path)
        .map_err(|e| (2, format!("failed to read {}: {e}", file_path.display())))?;
    let name_hint = file_path
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or("module");
    let compiled = compile_module(name_hint, file_path.to_str(), &content, format, &user_args)
        .map_err(|e| (2, format!("module compile error: {e}")))?;

    // Validate compiled rewrite/map-local/script syntax offline so malformed rules exit non-zero.
    let raw_rw = mahoro_core::config::compiled_module_to_raw_rewrites(&compiled);
    let raw_ml = mahoro_core::config::compiled_module_to_raw_map_locals(&compiled);
    let _ = compile_mitm_rules(
        &raw_rw,
        &raw_ml,
        DEFAULT_HTTP_ENGINE_MAX_BODY_SIZE,
        file_path.parent(),
    )
    .map_err(|e| (2, format!("module validation error: {e}")))?;
    let raw_scripts = mahoro_core::config::compiled_module_to_raw_scripts(&compiled);
    let _ = mahoro_core::config::validate_scripts(&raw_scripts, file_path.parent())
        .map_err(|e| (2, format!("module script validation error: {e}")))?;

    print!("{}", compiled.render_native_yaml());
    Ok(())
}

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

#[derive(Clone, PartialEq, Eq)]
enum CaIdentitySource {
    Pem {
        cert: PemSource,
        key: PemSource,
    },
    P12 {
        source: P12Source,
        passphrase: String,
    },
}

impl CaIdentitySource {
    fn load_ca(&self) -> Result<RootCa, mahoro_mitm::MitmError> {
        match self {
            Self::Pem { cert, key } => RootCa::from_sources(cert, key),
            Self::P12 { source, passphrase } => RootCa::from_p12_source(source, passphrase),
        }
    }

    fn watched_paths(&self) -> BTreeSet<PathBuf> {
        match self {
            Self::Pem { cert, key } => [cert.file_path(), key.file_path()]
                .into_iter()
                .flatten()
                .filter_map(watched_path)
                .collect(),
            Self::P12 { source, .. } => source
                .file_path()
                .into_iter()
                .filter_map(watched_path)
                .collect(),
        }
    }

    fn display_primary(&self) -> String {
        match self {
            Self::Pem { cert, .. } => display_source(cert),
            Self::P12 {
                source: P12Source::Inline(_),
                ..
            } => "<inline p12>".to_owned(),
            Self::P12 {
                source: P12Source::File(path),
                ..
            } => path.display().to_string(),
        }
    }

    fn display_key(&self) -> String {
        match self {
            Self::Pem { key, .. } => display_source(key),
            Self::P12 { .. } => "<p12>".to_owned(),
        }
    }
}

struct LoadedIdentity {
    source: CaIdentitySource,
    ca: RootCa,
    generated: bool,
}

impl LoadedIdentity {
    fn load(home: &Path, raw: &RawMitm) -> Result<Self, String> {
        if !raw.ca_p12.trim().is_empty() {
            if !raw.ca_cert.is_empty() || !raw.ca_key.is_empty() {
                return Err("mitm: ca-p12 cannot be combined with ca-cert or ca-key".to_owned());
            }
            let p12 = P12Source::from_config(home, &raw.ca_p12)
                .map_err(|error| format!("mitm: ca-p12: {error}"))?;
            let ca = RootCa::from_p12_source(&p12, &raw.ca_passphrase)
                .map_err(|error| format!("mitm: ca-p12: {error}"))?;
            return Ok(Self {
                source: CaIdentitySource::P12 {
                    source: p12,
                    passphrase: raw.ca_passphrase.clone(),
                },
                ca,
                generated: false,
            });
        }
        if raw.ca_cert.is_empty() && raw.ca_key.is_empty() {
            let cert_path = std::path::absolute(home.join(DEFAULT_CA_CERT_FILENAME))
                .unwrap_or_else(|_| home.join(DEFAULT_CA_CERT_FILENAME));
            let key_path = std::path::absolute(home.join(DEFAULT_CA_KEY_FILENAME))
                .unwrap_or_else(|_| home.join(DEFAULT_CA_KEY_FILENAME));
            let (ca, generated) = RootCa::load_or_generate(&cert_path, &key_path)
                .map_err(|error| format!("mitm: {error}"))?;
            return Ok(Self {
                source: CaIdentitySource::Pem {
                    cert: PemSource::File(cert_path),
                    key: PemSource::File(key_path),
                },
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
            source: CaIdentitySource::Pem { cert, key },
            ca,
            generated: false,
        })
    }

    fn watched_paths(&self) -> BTreeSet<PathBuf> {
        self.source.watched_paths()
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
    source: CaIdentitySource,
    _reload: Option<CertificateReload>,
}

/// Manages the daemon's active MITM Root CA store and file-change watcher.
#[derive(Default)]
pub(crate) struct MitmSlot {
    active: Option<ActiveMitm>,
    #[cfg(feature = "mitm-script")]
    script_manager: Option<Arc<ScriptManager>>,
}

impl Drop for MitmSlot {
    fn drop(&mut self) {
        #[cfg(feature = "mitm-script")]
        if let Some(prev) = self.script_manager.take() {
            prev.shutdown();
        }
    }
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
            source,
            ca,
            generated,
        } = loaded;
        let ca = Arc::new(ca);
        if let Some(active) = &self.active
            && active.source == source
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
                    source.display_primary(),
                    source.display_key(),
                    ca.fingerprint_sha256()
                ),
            );
        } else {
            log_line(
                "info",
                &format!(
                    "MITM Root CA loaded: cert={} sha256={}",
                    source.display_primary(),
                    ca.fingerprint_sha256()
                ),
            );
        }

        let store = Arc::new(RootCaStore::new(ca));
        let watch_store = store.clone();
        let watch_source = source.clone();
        let reload = match CertificateReload::watch(paths, move || match watch_source.load_ca() {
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
            source,
            _reload: reload,
        });
        Ok(())
    }

    /// Updates the Root CA lifecycle and attaches (or clears) [`MitmRuntime`],
    /// [`HttpEngineRuntime`], [`MitmRules`], [`CaptureStore`], and [`ScriptManager`] on `tunnel`.
    pub(crate) async fn configure_tunnel(
        &mut self,
        home: &Path,
        config: &ValidatedConfig,
        cache: Option<Arc<CacheStore>>,
        tunnel: &Arc<Tunnel>,
        is_reload: bool,
    ) -> Result<Option<Arc<MitmRuntime>>, String> {
        self.configure_tunnel_parts(
            home,
            &config.raw,
            config.mitm.as_ref(),
            config.http_engine.as_ref(),
            config.mitm_rules.as_ref(),
            config.capture.as_ref(),
            #[cfg(feature = "mitm-script")]
            &config.scripts,
            #[cfg(feature = "mitm-script")]
            &config.modules,
            #[cfg(feature = "mitm-script")]
            MitmAssetPolicy::Revalidate,
            cache,
            tunnel,
            is_reload,
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) async fn configure_tunnel_parts(
        &mut self,
        home: &Path,
        raw: &mahoro_core::config::RawConfig,
        validated_mitm: Option<&mahoro_core::config::ValidatedMitm>,
        validated_http_engine: Option<&mahoro_core::config::ValidatedHttpEngine>,
        validated_rules: Option<&Arc<MitmRules>>,
        validated_capture: Option<&mahoro_core::config::ValidatedCapture>,
        #[cfg(feature = "mitm-script")]
        validated_scripts: &[mahoro_core::config::ValidatedScriptRule],
        #[cfg(feature = "mitm-script")]
        validated_modules: &[mahoro_core::config::ValidatedModule],
        #[cfg(feature = "mitm-script")] asset_policy: MitmAssetPolicy<'_>,
        cache: Option<Arc<CacheStore>>,
        tunnel: &Arc<Tunnel>,
        is_reload: bool,
    ) -> Result<Option<Arc<MitmRuntime>>, String> {
        let default_max_body = validated_http_engine
            .map_or(raw.http_engine.max_body_size, |he| he.max_body_size)
            .max(1);

        #[cfg(feature = "mitm-script")]
        let resolved_bundle = if !validated_modules.is_empty() || !validated_scripts.is_empty() {
            Some(
                resolve_modules_and_scripts(
                    home,
                    raw,
                    validated_modules,
                    validated_scripts,
                    tunnel,
                    cache.as_ref(),
                    asset_policy,
                )
                .await?,
            )
        } else {
            None
        };

        #[cfg(feature = "mitm-script")]
        let rules: Option<Arc<MitmRules>> = match &resolved_bundle {
            Some(bundle) if !validated_modules.is_empty() => compile_mitm_rules(
                &bundle.rewrites,
                &bundle.map_locals,
                if raw.http_engine.enable || bundle.has_module_http_engine_hosts {
                    default_max_body
                } else {
                    DEFAULT_HTTP_ENGINE_MAX_BODY_SIZE
                },
                Some(home),
            )
            .map_err(|error| error.to_string())?,
            _ => match validated_rules {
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
            },
        };
        #[cfg(not(feature = "mitm-script"))]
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

        #[cfg(feature = "mitm-script")]
        let (script_manager, module_registry, module_rules_to_install, module_hosts_to_install) = {
            let scripts = resolved_bundle
                .as_ref()
                .map_or_else(Vec::new, |b| b.scripts.clone());
            let mod_reg = resolved_bundle
                .as_ref()
                .map(|b| Arc::clone(&b.module_registry));
            let mod_rules = resolved_bundle
                .as_ref()
                .map_or_else(Vec::new, |b| b.rules.clone());
            let mod_hosts = resolved_bundle
                .as_ref()
                .map_or_else(std::collections::BTreeMap::new, |b| b.hosts.clone());
            let mgr = if scripts.is_empty() && cache.is_none() {
                None
            } else {
                Some(Arc::new(ScriptManager::new(raw, tunnel, cache, scripts)?))
            };
            (mgr, mod_reg, mod_rules, mod_hosts)
        };
        #[cfg(not(feature = "mitm-script"))]
        let _ = (&cache, is_reload);

        #[cfg(feature = "mitm-script")]
        let script_interceptor: Option<Arc<dyn Interceptor>> =
            script_manager.as_ref().and_then(|mgr| mgr.interceptor());
        #[cfg(not(feature = "mitm-script"))]
        let script_interceptor: Option<Arc<dyn Interceptor>> = None;

        let interceptor: Arc<dyn Interceptor> = match (&rules, script_interceptor, &capture_store) {
            (Some(bundle), extra, cap) => bundle.build_interceptor_full(extra, cap.clone()),
            (None, Some(extra), Some(store)) => Arc::new(
                InterceptorChain::new()
                    .with_interceptor(extra)
                    .with_observer(Arc::new(CaptureInterceptor::new(Arc::clone(store)))),
            ),
            (None, Some(extra), None) => extra,
            (None, None, Some(store)) => Arc::new(
                InterceptorChain::new()
                    .with_observer(Arc::new(CaptureInterceptor::new(Arc::clone(store)))),
            ),
            (None, None, None) => Arc::new(NoopInterceptor),
        };

        self.update(home, &raw.mitm).await?;

        let mitm_runtime = if raw.mitm.enable {
            let store = self
                .store()
                .ok_or_else(|| "mitm: Root CA store unavailable".to_owned())?;
            #[cfg(feature = "mitm-script")]
            let matcher = match &resolved_bundle {
                Some(bundle) if !validated_modules.is_empty() => Arc::new(
                    HostPortMatcher::new(&bundle.mitm_hostnames, &raw.mitm.ports)
                        .map_err(|error| format!("mitm: {error}"))?,
                ),
                _ => match validated_mitm {
                    Some(validated) => Arc::clone(&validated.matcher),
                    None => Arc::new(
                        HostPortMatcher::new(&raw.mitm.hostname, &raw.mitm.ports)
                            .map_err(|error| format!("mitm: {error}"))?,
                    ),
                },
            };
            #[cfg(not(feature = "mitm-script"))]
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

        #[cfg(feature = "mitm-script")]
        let http_engine_enabled = raw.http_engine.enable
            || resolved_bundle
                .as_ref()
                .is_some_and(|b| b.has_module_http_engine_hosts);
        #[cfg(not(feature = "mitm-script"))]
        let http_engine_enabled = raw.http_engine.enable;

        if http_engine_enabled {
            #[cfg(feature = "mitm-script")]
            let (matcher, max_body_size) = match &resolved_bundle {
                Some(bundle) if bundle.has_module_http_engine_hosts => {
                    let matcher =
                        HostPortMatcher::new(&bundle.http_engine_hostnames, &raw.http_engine.ports)
                            .map_err(|error| format!("http-engine: {error}"))?;
                    (Arc::new(matcher), default_max_body)
                }
                _ => match validated_http_engine {
                    Some(validated) => (Arc::clone(&validated.matcher), validated.max_body_size),
                    None => {
                        let matcher =
                            HostPortMatcher::new(&raw.http_engine.hostname, &raw.http_engine.ports)
                                .map_err(|error| format!("http-engine: {error}"))?;
                        (Arc::new(matcher), raw.http_engine.max_body_size)
                    }
                },
            };
            #[cfg(not(feature = "mitm-script"))]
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
                Some(rt) => HttpEngineRuntime::from_mitm_runtime(matcher, rt, max_body_size),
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

        #[cfg(feature = "mitm-script")]
        {
            tunnel.replace_module_rule_lines(&module_rules_to_install);
            tunnel.replace_module_hosts(&module_hosts_to_install);
            tunnel.set_module_registry(module_registry);
            if let Some(prev) = self.script_manager.take() {
                prev.shutdown();
            }
            tunnel.set_script_manager(script_manager.clone());
            if let Some(mgr) = script_manager
                && mgr.has_scheduled_scripts()
            {
                mgr.start();
                let event = if is_reload {
                    LifecycleEvent::ConfigReloaded
                } else {
                    LifecycleEvent::Startup
                };
                let mgr_for_event = Arc::clone(&mgr);
                tokio::spawn(async move {
                    let _ = mgr_for_event.trigger_event(event).await;
                });
                self.script_manager = Some(mgr);
            }
        }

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

    #[cfg(feature = "mitm-script")]
    #[tokio::test]
    async fn store_survives_without_scripts_and_invalid_fingerprints_still_fail() {
        use mahoro_core::script::ScriptStore;

        let home = tempfile::tempdir().unwrap();
        let cache = Arc::new(CacheStore::open(home.path().join("mahoro-cache.redb")).unwrap());
        let mut cfg = mahoro_core::config::parse_and_validate_at(b"{}", home.path()).unwrap();
        let tunnel = Tunnel::from_raw_config(&cfg.raw, Some(cache.clone())).unwrap();
        let mut slot = MitmSlot::default();
        slot.configure_tunnel(home.path(), &cfg, Some(cache.clone()), &tunnel, false)
            .await
            .unwrap();
        let mgr = tunnel.script_manager().unwrap();
        assert!(mgr.store().unwrap().write("key", "payload"));
        assert_eq!(
            cache.get_script_store("key").unwrap().as_deref(),
            Some("payload")
        );
        assert!(mgr.run_script_now("missing").await.is_none());
        assert!(mgr.set_enabled("missing", true).is_none());
        assert!(mgr.summaries().is_empty());

        cfg.raw.global_client_fingerprint = "unsupported-browser".into();
        let err = ScriptManager::new(&cfg.raw, &tunnel, Some(cache), Vec::new()).unwrap_err();
        assert!(err.contains("unsupported-browser"), "{err}");
    }

    #[cfg(feature = "mitm-script")]
    #[tokio::test]
    async fn script_scheduler_starts_fires_lifecycle_events_and_cancels_on_reload() {
        let home = tempfile::tempdir().unwrap();
        let cache = Arc::new(CacheStore::open(home.path().join("mahoro-cache.redb")).unwrap());
        let cfg1 = mahoro_core::config::parse_and_validate_at(
            br#"
scripts:
  - name: boot-hook
    type: event
    event: startup
    code: |
      $persistentStore.write("booted", "lifecycle");
      $done();
  - name: fast-cron
    type: cron
    cron: "* * * * * *"
    code: |
      const n = parseInt($persistentStore.read("cron_n") || "0", 10);
      $persistentStore.write(String(n + 1), "cron_n");
      $done();
"#,
            home.path(),
        )
        .unwrap();
        let tunnel1 = Tunnel::from_raw_config(&cfg1.raw, Some(Arc::clone(&cache))).unwrap();
        let mut slot = MitmSlot::default();
        slot.configure_tunnel(
            home.path(),
            &cfg1,
            Some(Arc::clone(&cache)),
            &tunnel1,
            false,
        )
        .await
        .unwrap();

        tokio::time::timeout(Duration::from_secs(4), async {
            loop {
                let booted = cache.get_script_store("lifecycle").unwrap();
                let ticks = cache
                    .get_script_store("cron_n")
                    .unwrap()
                    .and_then(|s| s.parse::<u32>().ok())
                    .unwrap_or(0);
                if booted.as_deref() == Some("booted") && ticks >= 1 {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        })
        .await
        .expect("startup event and cron script executed");

        // Reload removes fast-cron and adds config-reloaded event script.
        let cfg2 = mahoro_core::config::parse_and_validate_at(
            br#"
scripts:
  - name: reload-hook
    type: event
    event: config-reloaded
    code: |
      $persistentStore.write("reloaded", "lifecycle");
      $done();
"#,
            home.path(),
        )
        .unwrap();
        let tunnel2 = Tunnel::from_raw_config(&cfg2.raw, Some(Arc::clone(&cache))).unwrap();
        slot.configure_tunnel(home.path(), &cfg2, Some(Arc::clone(&cache)), &tunnel2, true)
            .await
            .unwrap();

        tokio::time::timeout(Duration::from_secs(3), async {
            loop {
                if cache.get_script_store("lifecycle").unwrap().as_deref() == Some("reloaded") {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        })
        .await
        .expect("config-reloaded event executed");

        tokio::time::sleep(Duration::from_millis(100)).await;
        let count_after_reload = cache
            .get_script_store("cron_n")
            .unwrap()
            .and_then(|s| s.parse::<u32>().ok())
            .unwrap_or(0);
        tokio::time::sleep(Duration::from_millis(1300)).await;
        let count_later = cache
            .get_script_store("cron_n")
            .unwrap()
            .and_then(|s| s.parse::<u32>().ok())
            .unwrap_or(0);
        assert_eq!(
            count_after_reload, count_later,
            "old cron task must be canceled upon reload"
        );
    }

    #[cfg(feature = "mitm-script")]
    #[tokio::test]
    async fn live_remote_module_and_script_fetch_caches_atomically_and_rejects_sha256_mismatch() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

        let script_body = r#"$persistentStore.write("from-remote-mod", "mod_key"); $done();"#;
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let module_body = format!(
            "#!name=RemoteMod\n[MITM]\nhostname = %APPEND% remote.example.com, -pin.example.com\n[URL Rewrite]\n^https://remote\\.example\\.com/ad _ reject-tinygif\n[Script]\nboot-remote = type=event, event-name=startup, script-path=http://{addr}/boot.js\n"
        );
        let module_sha = {
            use sha2::{Digest, Sha256};
            Sha256::digest(module_body.as_bytes())
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect::<String>()
        };
        let mod_for_srv = module_body.clone();
        let script_for_srv = script_body.to_owned();

        let server = tokio::spawn(async move {
            for _ in 0..8 {
                let Ok((mut sock, _)) = listener.accept().await else {
                    break;
                };
                let mod_body = mod_for_srv.clone();
                let scr_body = script_for_srv.clone();
                tokio::spawn(async move {
                    let mut buf = [0u8; 4096];
                    let n = sock.read(&mut buf).await.unwrap_or(0);
                    let req = String::from_utf8_lossy(&buf[..n]);
                    let first_line = req.lines().next().unwrap_or("");
                    let (body, etag) = if first_line.contains("/boot.js") {
                        (scr_body.as_bytes(), "\"js-v1\"")
                    } else {
                        (mod_body.as_bytes(), "\"mod-v1\"")
                    };
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nETag: {etag}\r\nConnection: close\r\n\r\n",
                        body.len()
                    );
                    let _ = sock.write_all(resp.as_bytes()).await;
                    let _ = sock.write_all(body).await;
                });
            }
        });

        let home = tempfile::tempdir().unwrap();
        let cache = Arc::new(CacheStore::open(home.path().join("mahoro-cache.redb")).unwrap());

        // 1. Mismatched sha256 pin is rejected cleanly and NEVER writes a cached file.
        let bad_cfg_yaml = format!(
            "modules:\n  - name: remote-bad\n    url: http://{addr}/demo.sgmodule\n    sha256: {}\n",
            "0".repeat(64)
        );
        let bad_cfg =
            mahoro_core::config::parse_and_validate_at(bad_cfg_yaml.as_bytes(), home.path())
                .unwrap();
        // Offline validation performed zero cache writes!
        assert!(!home.path().join("modules").exists());
        let bad_tunnel = Tunnel::from_raw_config(&bad_cfg.raw, Some(Arc::clone(&cache))).unwrap();
        let mut slot = MitmSlot::default();
        let err = slot
            .configure_tunnel(
                home.path(),
                &bad_cfg,
                Some(Arc::clone(&cache)),
                &bad_tunnel,
                false,
            )
            .await
            .unwrap_err();
        assert!(
            err.contains("integrity mismatch"),
            "expected sha256 integrity error, got: {err}"
        );
        assert!(
            !home
                .path()
                .join("modules")
                .join("remote-bad.sgmodule")
                .exists()
        );

        // 2. Correct sha256 pin fetches module + remote script, caches atomically under -d,
        //    merges MITM rules/scripts, and executes the remote startup script.
        let good_cfg_yaml = format!(
            "modules:\n  - name: remote-good\n    url: http://{addr}/demo.sgmodule\n    sha256: {module_sha}\n"
        );
        let good_cfg =
            mahoro_core::config::parse_and_validate_at(good_cfg_yaml.as_bytes(), home.path())
                .unwrap();
        let good_tunnel = Tunnel::from_raw_config(&good_cfg.raw, Some(Arc::clone(&cache))).unwrap();
        slot.configure_tunnel(
            home.path(),
            &good_cfg,
            Some(Arc::clone(&cache)),
            &good_tunnel,
            false,
        )
        .await
        .unwrap();

        assert!(
            home.path()
                .join("modules")
                .join("remote-good.sgmodule")
                .exists()
        );
        let scripts_dir_entries: Vec<_> = std::fs::read_dir(home.path().join("scripts"))
            .unwrap()
            .collect();
        assert_eq!(scripts_dir_entries.len(), 1);
        let reg = good_tunnel.module_registry().unwrap();
        let mods = reg.summaries();
        assert_eq!(mods.len(), 1);
        assert_eq!(mods[0].name, "remote-good");
        assert_eq!(mods[0].rewrites, 1);
        assert_eq!(mods[0].scripts, 1);
        assert_eq!(mods[0].sha256.as_deref(), Some(module_sha.as_str()));

        tokio::time::timeout(Duration::from_secs(3), async {
            loop {
                if cache.get_script_store("mod_key").unwrap().as_deref() == Some("from-remote-mod")
                {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(40)).await;
            }
        })
        .await
        .expect("remote module startup script executed");

        server.abort();
    }

    #[cfg(feature = "mitm-script")]
    #[tokio::test]
    async fn module_rules_and_hosts_replace_on_refresh_and_clear_on_disable() {
        let home = tempfile::tempdir().unwrap();
        let cache = Arc::new(CacheStore::open(home.path().join("mahoro-cache.redb")).unwrap());
        let mod_path = home.path().join("net.sgmodule");
        std::fs::write(
            &mod_path,
            "#!name=NetMod\n[Rule]\nDOMAIN,mod-v1.test,REJECT\n[Host]\nmod-host.test = 198.51.100.77\n",
        )
        .unwrap();

        let enabled_yaml =
            b"rules:\n  - MATCH,DIRECT\nmodules:\n  - name: net-mod\n    path: net.sgmodule\n";
        let cfg1 = mahoro_core::config::parse_and_validate_at(enabled_yaml, home.path()).unwrap();
        let tunnel = Tunnel::from_raw_config(&cfg1.raw, Some(Arc::clone(&cache))).unwrap();
        let mut slot = MitmSlot::default();
        slot.configure_tunnel(home.path(), &cfg1, Some(Arc::clone(&cache)), &tunnel, false)
            .await
            .unwrap();

        assert_eq!(tunnel.rules_info().len(), 2);
        assert_eq!(tunnel.rules_info()[0].payload, "mod-v1.test");
        assert_eq!(
            tunnel
                .resolver()
                .host_override("mod-host.test")
                .and_then(|v| v.ip()),
            Some("198.51.100.77".parse().unwrap())
        );

        // Update module file and re-configure on the SAME tunnel -> rules & hosts replace (no duplicates!).
        std::fs::write(
            &mod_path,
            "#!name=NetMod\n[Rule]\nDOMAIN,mod-v2.test,REJECT\n[Host]\nmod-host-v2.test = 198.51.100.88\n",
        )
        .unwrap();
        let cfg2 = mahoro_core::config::parse_and_validate_at(enabled_yaml, home.path()).unwrap();
        slot.configure_tunnel(home.path(), &cfg2, Some(Arc::clone(&cache)), &tunnel, true)
            .await
            .unwrap();

        assert_eq!(tunnel.rules_info().len(), 2);
        assert_eq!(tunnel.rules_info()[0].payload, "mod-v2.test");
        assert!(tunnel.resolver().host_override("mod-host.test").is_none());
        assert_eq!(
            tunnel
                .resolver()
                .host_override("mod-host-v2.test")
                .and_then(|v| v.ip()),
            Some("198.51.100.88".parse().unwrap())
        );

        // Disabling module removes BOTH its routing rules AND host overrides cleanly.
        let disabled_yaml = b"rules:\n  - MATCH,DIRECT\nmodules:\n  - name: net-mod\n    path: net.sgmodule\n    enabled: false\n";
        let cfg3 = mahoro_core::config::parse_and_validate_at(disabled_yaml, home.path()).unwrap();
        slot.configure_tunnel(home.path(), &cfg3, Some(Arc::clone(&cache)), &tunnel, true)
            .await
            .unwrap();

        assert_eq!(tunnel.rules_info().len(), 1);
        assert_eq!(tunnel.rules_info()[0].rule_type, "Match");
        assert!(
            tunnel
                .resolver()
                .host_override("mod-host-v2.test")
                .is_none()
        );
    }
}
