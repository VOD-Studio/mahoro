#![doc = include_str!("../README.md")]

use std::sync::{Arc, LazyLock};

use tokio::io::{AsyncRead, AsyncWrite};
use tokio_rustls::{
    TlsConnector,
    rustls::{ClientConfig, crypto::CryptoProvider},
};
pub use tokio_rustls::{
    client::TlsStream,
    rustls::{RootCertStore, pki_types::ServerName},
};
use url::Url;

mod underlay;
pub use underlay::{AsyncStream, BoxAsyncStream, NetUnderlay, UnderlayTcpDialer, unbracket_host};

// 不依赖进程的默认 TLS 后端，避免同时链接多个后端时自动选择失败。
#[expect(deprecated, reason = "沿用 Mahoro 在 OHOS 上使用的 ring 后端")]
static PROVIDER: LazyLock<Arc<CryptoProvider>> =
    LazyLock::new(|| Arc::new(tokio_rustls::rustls::crypto::ring::default_provider()));

#[cfg(feature = "insecure")]
mod insecure;

#[cfg(feature = "insecure")]
pub use insecure::connect_insecure;

static ROOT_CERT_STORE: LazyLock<Arc<RootCertStore>> = LazyLock::new(|| {
    Arc::new(RootCertStore {
        roots: webpki_roots::TLS_SERVER_ROOTS.into(),
    })
});

/// Establishes a TLS stream with a server over an existing connection.
///
/// See module-level documentation for information on root certificates.
pub async fn connect<Io>(
    server_name: ServerName<'_>,
    io: Io,
    underlay: &NetUnderlay,
) -> std::io::Result<TlsStream<Io>>
where
    Io: AsyncRead + AsyncWrite + Unpin,
{
    connect_alpn::<Io>(server_name, io, [], underlay).await
}

/// Establishes a TLS stream with a server over an existing connection, with an optional set of
/// ALPN protocols to negotiate.
///
/// See module-level documentation for information on root certificates.
pub async fn connect_alpn<Io>(
    server_name: ServerName<'_>,
    io: Io,
    alpn: impl IntoIterator<Item = Vec<u8>>,
    underlay: &NetUnderlay,
) -> tokio::io::Result<TlsStream<Io>>
where
    Io: AsyncRead + AsyncWrite + Unpin,
{
    let roots = underlay
        .root_cert_store
        .clone()
        .unwrap_or_else(|| ROOT_CERT_STORE.clone());
    let mut rustls_config = ClientConfig::builder_with_provider(PROVIDER.clone())
        .with_safe_default_protocol_versions()
        .map_err(std::io::Error::other)?
        .with_root_certificates(roots)
        .with_no_client_auth();

    rustls_config.alpn_protocols.extend(alpn);

    let connector = TlsConnector::from(Arc::new(rustls_config));

    let stream = connector.connect(server_name.to_owned(), io).await?;

    Ok(stream)
}

/// If possible, converts the host portion of the given [`Url`] to a [`ServerName`] for establishing
/// TLS streams.
pub fn server_name(url: &Url) -> Option<ServerName<'_>> {
    ServerName::try_from(unbracket_host(url.host_str()?)).ok()
}
