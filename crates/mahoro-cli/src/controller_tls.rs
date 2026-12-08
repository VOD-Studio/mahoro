use std::collections::BTreeSet;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use axum_server::Server;
use axum_server::tls_rustls::{RustlsAcceptor, RustlsConfig};
use mahoro_core::config::RawConfig;
use mahoro_tls::ca::{ClientAuthMode, build_server_config_with_auth};
use notify::{RecommendedWatcher, RecursiveMode, Watcher};
use tokio::net::TcpListener;
use tokio::sync::mpsc;
use tokio::task::JoinHandle;

type TlsServer = Server<SocketAddr, RustlsAcceptor>;

pub(crate) async fn bind(
    home: &Path,
    raw: &RawConfig,
) -> Result<(TlsServer, Option<CertificateReload>), String> {
    let identity = Arc::new(ServerIdentity::from_config(home, raw)?);
    let config = identity.load()?;
    let address = &raw.external_controller_tls;
    let listener =
        crate::controller_listeners::bind_tcp(address, raw.external_controller_routing_mark)
            .await
            .and_then(TcpListener::into_std)
            .map_err(|error| format!("external-controller-tls {address}: {error}"))?;
    let server = axum_server::from_tcp_rustls(listener, config.clone())
        .map_err(|error| format!("external-controller-tls {address}: {error}"))?;
    let rotation = match CertificateReload::start(identity, config) {
        Ok(rotation) => rotation,
        Err(error) => {
            eprintln!("watch external-controller-tls key pair: {error}");
            None
        }
    };
    Ok((server, rotation))
}

enum Pem {
    Inline(Vec<u8>),
    File(PathBuf),
}

impl Pem {
    fn from_config(home: &Path, value: &str, label: &str) -> Result<Self, String> {
        if value
            .lines()
            .any(|line| line.trim_start().starts_with("-----BEGIN "))
        {
            return Ok(Self::Inline(value.as_bytes().to_vec()));
        }
        if value.is_empty() {
            return Err(format!("external-controller-tls: missing {label}"));
        }
        let path = std::path::absolute(home.join(value))
            .map_err(|error| format!("external-controller-tls {label}: {error}"))?;
        Ok(Self::File(path))
    }

    fn read(&self) -> Result<std::borrow::Cow<'_, [u8]>, String> {
        match self {
            Self::Inline(pem) => Ok(pem.as_slice().into()),
            Self::File(path) => std::fs::read(path)
                .map(Into::into)
                .map_err(|error| format!("external-controller-tls {}: {error}", path.display())),
        }
    }

    fn watched_path(&self) -> Option<PathBuf> {
        let Self::File(path) = self else {
            return None;
        };
        // Watch the containing directory so an atomic file replacement keeps the watch active.
        let parent = path.parent()?.canonicalize().ok()?;
        Some(parent.join(path.file_name()?))
    }
}

struct ServerIdentity {
    certificate: Pem,
    key: Pem,
    mode: ClientAuthMode,
    client_ca: Vec<u8>,
}

impl ServerIdentity {
    fn from_config(home: &Path, raw: &RawConfig) -> Result<Self, String> {
        let certificate = Pem::from_config(home, &raw.tls.certificate, "certificate")?;
        let key = Pem::from_config(home, &raw.tls.private_key, "private key")?;
        let mode = ClientAuthMode::from_config(
            &raw.tls.client_auth_type,
            !raw.tls.client_auth_cert.is_empty(),
        );
        let client_ca = if mode.verifies_chain() {
            Pem::from_config(home, &raw.tls.client_auth_cert, "client CA certificates")?
                .read()?
                .into_owned()
        } else {
            Vec::new()
        };
        Ok(Self {
            certificate,
            key,
            mode,
            client_ca,
        })
    }

    fn load(&self) -> Result<RustlsConfig, String> {
        let cert = self.certificate.read()?;
        let key = self.key.read()?;
        build_server_config_with_auth(
            &cert,
            &key,
            vec![b"h2".to_vec(), b"http/1.1".to_vec()],
            self.mode,
            &self.client_ca,
        )
        .map(RustlsConfig::from_config)
        .map_err(|error| format!("external-controller-tls: {error}"))
    }
}

pub(crate) struct CertificateReload {
    _watcher: RecommendedWatcher,
    task: JoinHandle<()>,
}

impl CertificateReload {
    fn start(
        identity: Arc<ServerIdentity>,
        config: RustlsConfig,
    ) -> Result<Option<Self>, notify::Error> {
        let paths: BTreeSet<_> = [
            identity.certificate.watched_path(),
            identity.key.watched_path(),
        ]
        .into_iter()
        .flatten()
        .collect();
        if paths.is_empty() {
            return Ok(None);
        }
        let parents: BTreeSet<_> = paths
            .iter()
            .filter_map(|path| path.parent().map(Path::to_owned))
            .collect();
        let (wake, mut events) = mpsc::channel(1);
        let queue = wake.clone();
        let mut watcher =
            notify::recommended_watcher(move |event: notify::Result<notify::Event>| {
                if event.is_ok_and(|event| {
                    !event.kind.is_access() && event.paths.iter().any(|path| paths.contains(path))
                }) {
                    let _ = queue.try_send(());
                }
            })?;
        for parent in parents {
            watcher.watch(&parent, RecursiveMode::NonRecursive)?;
        }
        // Recheck after registration in case a file changed during listener setup.
        let _ = wake.try_send(());
        let task = tokio::spawn(async move {
            while events.recv().await.is_some() {
                tokio::time::sleep(Duration::from_millis(100)).await;
                let identity = identity.clone();
                if let Ok(Ok(candidate)) =
                    tokio::task::spawn_blocking(move || identity.load()).await
                {
                    config.reload_from_config(candidate.get_inner());
                }
            }
        });
        Ok(Some(Self {
            _watcher: watcher,
            task,
        }))
    }
}

impl Drop for CertificateReload {
    fn drop(&mut self) {
        self.task.abort();
    }
}
