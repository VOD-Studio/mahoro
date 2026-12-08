use std::future::Future;
use std::io;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::{Arc, Mutex, RwLock};
use std::time::Duration;

use axum_server::accept::Accept;
use axum_server::{Control, Handle, Server};
use mahoro_api::Controller;
use mahoro_core::config::RawConfig;
use mahoro_tls::openssl_ech::{ServerEchKeys, ServerIdentity as OpenSslIdentity, server_context};
use openssl::ssl::{Ssl, SslContext};
use tokio::net::TcpStream;
use tokio::task::JoinSet;
use tokio_openssl::SslStream;

use super::{CertificateReload, Pem, ServerIdentity, bind_tcp};

#[derive(Clone)]
struct EchAcceptor(Arc<RwLock<SslContext>>);

impl EchAcceptor {
    fn replace_context(&self, context: SslContext) {
        *self.0.write().unwrap_or_else(|error| error.into_inner()) = context;
    }
}

impl<S: Send + 'static> Accept<TcpStream, S> for EchAcceptor {
    type Stream = SslStream<TcpStream>;
    type Service = S;
    type Future = Pin<Box<dyn Future<Output = io::Result<(Self::Stream, S)>> + Send>>;

    fn accept(&self, tcp: TcpStream, service: S) -> Self::Future {
        let context = self
            .0
            .read()
            .unwrap_or_else(|error| error.into_inner())
            .clone();
        Box::pin(async move {
            let ssl = Ssl::new(&context).map_err(io::Error::other)?;
            let mut stream = SslStream::new(ssl, tcp).map_err(io::Error::other)?;
            tokio::time::timeout(Duration::from_secs(10), Pin::new(&mut stream).accept())
                .await
                .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "TLS handshake timed out"))?
                .map_err(io::Error::other)?;
            Ok((stream, service))
        })
    }
}

struct Source {
    home: PathBuf,
    pair: ServerIdentity,
    keys: Pem,
}

impl Source {
    fn identity(&self) -> Result<OpenSslIdentity, String> {
        match &self.pair.key_pair {
            Some((cert, key)) => OpenSslIdentity::from_pem(&cert.read()?, &key.read()?),
            None => OpenSslIdentity::ephemeral(),
        }
        .map_err(|error| error.to_string())
    }

    fn keys(&self) -> Result<ServerEchKeys, String> {
        let bytes = if let Pem::File(path) = &self.keys
            && !cfg!(feature = "android-cmfa")
            && !std::env::var("SKIP_SAFE_PATH_CHECK").is_ok_and(|value| {
                matches!(value.as_str(), "1" | "t" | "T" | "true" | "TRUE" | "True")
            }) {
            crate::executor::read_reload_path(&self.home, path)?.into()
        } else {
            self.keys.read()?
        };
        ServerEchKeys::from_pem(&bytes).map_err(|error| error.to_string())
    }

    fn context(
        &self,
        identity: &OpenSslIdentity,
        keys: &ServerEchKeys,
    ) -> Result<SslContext, String> {
        server_context(identity, keys, self.pair.mode, &self.pair.client_ca)
            .map_err(|error| error.to_string())
    }
}

struct Active {
    identity: OpenSslIdentity,
    keys: ServerEchKeys,
}

pub(super) async fn serve(
    home: &Path,
    raw: &RawConfig,
    options: mahoro_net::listener::TcpListenOptions,
    controller: &Controller,
    control: Control,
    tasks: &mut JoinSet<io::Result<()>>,
) -> Result<(), String> {
    let source = Arc::new(Source {
        home: home.to_owned(),
        pair: ServerIdentity::from_config(home, raw)?,
        keys: Pem::from_config(home, &raw.tls.ech_key, "ECH keys")?,
    });
    let (active, context) = {
        let source = source.clone();
        tokio::task::spawn_blocking(move || {
            let identity = source.identity()?;
            let keys = source.keys()?;
            let context = source.context(&identity, &keys)?;
            Ok::<_, String>((Active { identity, keys }, context))
        })
        .await
        .map_err(|error| error.to_string())??
    };
    let listener = bind_tcp(raw, options).await?;
    let acceptor = EchAcceptor(Arc::new(RwLock::new(context)));
    let mut paths = source.pair.watched_paths();
    paths.extend(source.keys.watched_path());
    let active = Mutex::new(active);
    let reload = {
        let acceptor = acceptor.clone();
        match CertificateReload::watch(paths, move || {
            let mut active = active.lock().unwrap_or_else(|error| error.into_inner());
            if source.pair.key_pair.is_some()
                && let Ok(identity) = source.identity()
                && let Ok(context) = source.context(&identity, &active.keys)
            {
                active.identity = identity;
                acceptor.replace_context(context);
            }
            if let Ok(keys) = source.keys()
                && let Ok(context) = source.context(&active.identity, &keys)
            {
                active.keys = keys;
                acceptor.replace_context(context);
            }
        }) {
            Ok(reload) => reload,
            Err(error) => {
                eprintln!("watch external-controller-tls certificate and ECH keys: {error}");
                None
            }
        }
    };
    let server = Server::<SocketAddr>::from_listener(listener)
        .acceptor(acceptor)
        .handle(Handle::with_control(control));
    let router = controller.clone().router_with_config(raw);
    tasks.spawn(async move {
        let _reload = reload;
        server.serve(router.into_make_service()).await
    });
    Ok(())
}
