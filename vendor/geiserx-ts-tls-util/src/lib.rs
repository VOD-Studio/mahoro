#![doc = include_str!("../README.md")]

use std::io;
use std::sync::{Arc, LazyLock};

use tokio::io::{AsyncRead, AsyncWrite};
use tokio_rustls::{
    TlsConnector,
    rustls::{
        ClientConfig, ConfigBuilder, WantsVerifier,
        crypto::CryptoProvider,
        pki_types::{CertificateDer, pem},
    },
};
pub use tokio_rustls::{
    client::TlsStream,
    rustls::{RootCertStore, pki_types::ServerName},
};
use url::Url;

#[cfg(feature = "insecure")]
mod insecure;

#[cfg(feature = "insecure")]
pub use insecure::connect_insecure;

mod pinned;
pub mod underlay;

pub use pinned::connect_pinned;
pub use underlay::{AsyncStream, BoxAsyncStream, NetUnderlay, UnderlayTcpDialer, unbracket_host};

/// Share the explicit ring provider without relying on the process-wide rustls default.
pub fn ring_provider() -> Arc<CryptoProvider> {
    #[expect(
        deprecated,
        reason = "ring backend keeps cross-compilation portable without CMake"
    )]
    static PROVIDER: LazyLock<Arc<CryptoProvider>> =
        LazyLock::new(|| Arc::new(tokio_rustls::rustls::crypto::ring::default_provider()));
    Arc::clone(&PROVIDER)
}

fn client_builder() -> io::Result<ConfigBuilder<ClientConfig, WantsVerifier>> {
    // Auto-detection can panic when the final binary enables both ring and aws-lc-rs.
    ClientConfig::builder_with_provider(ring_provider())
        .with_safe_default_protocol_versions()
        .map_err(|e| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("rustls provider/protocol setup failed: {e}"),
            )
        })
}

/// Env var naming a PEM file of additional trust-anchor certificate(s) to add to
/// the root store, on top of the public webpki roots. This is how a self-hosted
/// control server with a private/self-signed CA is trusted
/// without disabling verification. Unset ⇒ public roots only (unchanged default).
const EXTRA_CA_PEM_VAR: &str = "TS_RS_EXTRA_CA_PEM";

static ROOT_CERT_STORE: LazyLock<Arc<RootCertStore>> = LazyLock::new(|| {
    let mut store = RootCertStore {
        roots: webpki_roots::TLS_SERVER_ROOTS.into(),
    };

    // Additively trust a private control-plane CA when configured. Failures are
    // logged but non-fatal: the public roots still stand, and a genuinely
    // unreachable/invalid CA surfaces as a handshake error at connect time
    // rather than silently weakening trust.
    if let Ok(path) = std::env::var(EXTRA_CA_PEM_VAR) {
        match load_pem_certs(&path) {
            Ok(certs) => {
                let (added, ignored) = store.add_parsable_certificates(certs);
                tracing::info!(
                    %path, added, ignored,
                    "loaded extra control-plane CA cert(s) into root store"
                );
            }
            Err(e) => {
                tracing::error!(error = %e, %path, "failed to load {EXTRA_CA_PEM_VAR}");
            }
        }
    }

    Arc::new(store)
});

/// Read and PEM-decode all certificates from `path`.
fn load_pem_certs(path: &str) -> io::Result<Vec<CertificateDer<'static>>> {
    pem_objects(io::BufReader::new(std::fs::File::open(path)?)).collect()
}

#[doc(hidden)]
pub fn pem_objects<T: pem::PemObject>(
    reader: impl io::BufRead,
) -> impl Iterator<Item = io::Result<T>> {
    pem::ReadIter::new(reader).map(|item| item.map_err(pem_error))
}

fn pem_error(error: pem::Error) -> io::Error {
    let message = match error {
        pem::Error::Io(error) => return error,
        pem::Error::MissingSectionEnd { end_marker } => {
            format!(
                "section end {:?} missing",
                String::from_utf8_lossy(&end_marker)
            )
        }
        pem::Error::IllegalSectionStart { line } => {
            format!("illegal section start: {:?}", String::from_utf8_lossy(&line))
        }
        pem::Error::Base64Decode(message) => message,
        other => format!("{other:?}"),
    };
    io::Error::new(io::ErrorKind::InvalidData, message)
}

/// Establishes a TLS stream with a server over an existing connection.
///
/// See module-level documentation for information on root certificates.
pub async fn connect<Io>(server_name: ServerName<'_>, io: Io) -> std::io::Result<TlsStream<Io>>
where
    Io: AsyncRead + AsyncWrite + Unpin,
{
    connect_alpn_with_roots::<Io>(server_name, io, [], None).await
}

/// Establishes a TLS stream with a server over an existing connection, optionally overriding the
/// trust root store.
pub async fn connect_with_roots<Io>(
    server_name: ServerName<'_>,
    io: Io,
    root_store: Option<Arc<RootCertStore>>,
) -> std::io::Result<TlsStream<Io>>
where
    Io: AsyncRead + AsyncWrite + Unpin,
{
    connect_alpn_with_roots::<Io>(server_name, io, [], root_store).await
}

/// Establishes a TLS stream with a server over an existing connection, with an optional set of
/// ALPN protocols to negotiate.
///
/// See module-level documentation for information on root certificates.
pub async fn connect_alpn<Io>(
    server_name: ServerName<'_>,
    io: Io,
    alpn: impl IntoIterator<Item = Vec<u8>>,
) -> tokio::io::Result<TlsStream<Io>>
where
    Io: AsyncRead + AsyncWrite + Unpin,
{
    connect_alpn_with_roots::<Io>(server_name, io, alpn, None).await
}

/// Establishes a TLS stream with a server over an existing connection, with an optional set of
/// ALPN protocols to negotiate and an optional custom trust root store.
pub async fn connect_alpn_with_roots<Io>(
    server_name: ServerName<'_>,
    io: Io,
    alpn: impl IntoIterator<Item = Vec<u8>>,
    root_store: Option<Arc<RootCertStore>>,
) -> tokio::io::Result<TlsStream<Io>>
where
    Io: AsyncRead + AsyncWrite + Unpin,
{
    let mut rustls_config = client_builder()?
        .with_root_certificates(root_store.unwrap_or_else(|| ROOT_CERT_STORE.clone()))
        .with_no_client_auth();

    rustls_config
        .alpn_protocols
        .extend(alpn.into_iter().map(|x| x.to_owned()));

    let connector = TlsConnector::from(Arc::new(rustls_config));

    let stream = connector.connect(server_name.to_owned(), io).await?;

    Ok(stream)
}

/// If possible, converts the host portion of the given [`Url`] to a [`ServerName`] for establishing
/// TLS streams.
pub fn server_name(url: &Url) -> Option<ServerName<'_>> {
    match url.host()? {
        url::Host::Ipv6(ip) => Some(ip.into()),
        _ => ServerName::try_from(url.host_str()?).ok(),
    }
}
