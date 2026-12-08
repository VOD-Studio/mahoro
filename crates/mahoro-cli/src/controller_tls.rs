#[cfg(feature = "controller-ech")]
mod ech;

use std::collections::BTreeSet;
use std::io;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use axum_server::tls_rustls::{RustlsAcceptor, RustlsConfig};
use axum_server::{Control, Handle, Server};
use mahoro_api::Controller;
use mahoro_core::config::RawConfig;
use mahoro_tls::ca::{
    ClientAuthMode, build_ephemeral_server_config, build_server_config_with_auth,
};
use notify::{RecommendedWatcher, RecursiveMode, Watcher};
use tokio::net::TcpListener;
use tokio::sync::mpsc;
use tokio::task::{JoinHandle, JoinSet};

type TlsServer = Server<SocketAddr, RustlsAcceptor>;

pub(crate) async fn serve(
    home: &Path,
    raw: &RawConfig,
    options: mahoro_net::listener::TcpListenOptions,
    controller: &Controller,
    control: Control,
    tasks: &mut JoinSet<io::Result<()>>,
) -> Result<(), String> {
    #[cfg(feature = "controller-ech")]
    if !raw.tls.ech_key.is_empty() {
        return ech::serve(home, raw, options, controller, control, tasks).await;
    }
    let (server, reload) = bind(home, raw, options).await?;
    let server = server.handle(Handle::with_control(control));
    let router = controller.clone().router_with_config(raw);
    tasks.spawn(async move {
        let _reload = reload;
        server.serve(router.into_make_service()).await
    });
    Ok(())
}

async fn bind(
    home: &Path,
    raw: &RawConfig,
    options: mahoro_net::listener::TcpListenOptions,
) -> Result<(TlsServer, Option<CertificateReload>), String> {
    let identity = Arc::new(ServerIdentity::from_config(home, raw)?);
    let config = {
        let identity = identity.clone();
        tokio::task::spawn_blocking(move || identity.load())
            .await
            .map_err(|error| error.to_string())??
    };
    let address = &raw.external_controller_tls;
    let listener = bind_tcp(raw, options)
        .await?
        .into_std()
        .map_err(|error| format!("external-controller-tls {address}: {error}"))?;
    let server = axum_server::from_tcp_rustls(listener, config.clone())
        .map_err(|error| format!("external-controller-tls {address}: {error}"))?;
    let rotation = match CertificateReload::watch(identity.watched_paths(), move || {
        if let Ok(candidate) = identity.load() {
            config.reload_from_config(candidate.get_inner());
        }
    }) {
        Ok(rotation) => rotation,
        Err(error) => {
            eprintln!("watch external-controller-tls key pair: {error}");
            None
        }
    };
    Ok((server, rotation))
}

async fn bind_tcp(
    raw: &RawConfig,
    options: mahoro_net::listener::TcpListenOptions,
) -> Result<TcpListener, String> {
    let address = &raw.external_controller_tls;
    crate::controller_listeners::bind_tcp(address, raw.external_controller_routing_mark, options)
        .await
        .map_err(|error| format!("external-controller-tls {address}: {error}"))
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
    key_pair: Option<(Pem, Pem)>,
    mode: ClientAuthMode,
    client_ca: Vec<u8>,
}

impl ServerIdentity {
    fn from_config(home: &Path, raw: &RawConfig) -> Result<Self, String> {
        let key_pair = if raw.tls.certificate.is_empty() && raw.tls.private_key.is_empty() {
            None
        } else {
            Some((
                Pem::from_config(home, &raw.tls.certificate, "certificate")?,
                Pem::from_config(home, &raw.tls.private_key, "private key")?,
            ))
        };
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
            key_pair,
            mode,
            client_ca,
        })
    }

    fn load(&self) -> Result<RustlsConfig, String> {
        let alpn = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
        let config = match &self.key_pair {
            Some((certificate, key)) => build_server_config_with_auth(
                &certificate.read()?,
                &key.read()?,
                alpn,
                self.mode,
                &self.client_ca,
            ),
            None => build_ephemeral_server_config(alpn, self.mode, &self.client_ca),
        };
        config
            .map(RustlsConfig::from_config)
            .map_err(|error| format!("external-controller-tls: {error}"))
    }

    fn watched_paths(&self) -> BTreeSet<PathBuf> {
        self.key_pair
            .as_ref()
            .into_iter()
            .flat_map(|(cert, key)| [cert.watched_path(), key.watched_path()])
            .flatten()
            .collect()
    }
}

struct CertificateReload {
    _watcher: RecommendedWatcher,
    task: JoinHandle<()>,
}

impl CertificateReload {
    fn watch(
        paths: BTreeSet<PathBuf>,
        reload: impl Fn() + Send + Sync + 'static,
    ) -> Result<Option<Self>, notify::Error> {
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
        let reload = Arc::new(reload);
        let task = tokio::spawn(async move {
            while events.recv().await.is_some() {
                tokio::time::sleep(Duration::from_millis(100)).await;
                let reload = reload.clone();
                let _ = tokio::task::spawn_blocking(move || reload()).await;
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
