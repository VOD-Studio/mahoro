//! Connection-scoped ClientHello finalization for transports that keep the raw carrier.

use std::fmt;
use std::io;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use rustls_shaped as shaped_rustls;
use shaped_rustls::client::danger::{
    HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier,
};
use shaped_rustls::client::{
    ClientHelloContext, ClientHelloCustomizer, ClientHelloPlan, EchConfig, EchMode,
    FinalizesClientHello, Resumption,
};
use shaped_rustls::crypto::tls12::LegacyClientConfig;
use shaped_rustls::crypto::{CryptoProvider, verify_tls12_signature, verify_tls13_signature};
use shaped_rustls::pki_types::{CertificateDer, EchConfigListBytes, ServerName, UnixTime};
use shaped_rustls::sign::SingleCertAndKey;
use shaped_rustls::{
    ClientConfig, ClientConnection, DigitallySignedStruct, Error, SignatureScheme,
};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

use crate::ca::{CaError, build_root_store, default_crypto_provider, parse_pem_keypair};
use crate::client::{
    EchSource, TlsClientError, TlsClientOptions, custom_certificate_verifier_with_roots,
};
use crate::fingerprint;

struct Finalize<F> {
    sign: F,
    signed: AtomicBool,
}

impl<F> fmt::Debug for Finalize<F> {
    fn fmt(&self, fmt: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt.write_str("ClientHello session ID finalizer")
    }
}

impl<F: Fn(&mut [u8]) -> io::Result<()> + Send + Sync> FinalizesClientHello for Finalize<F> {
    fn finalize_client_hello(&self, hello: &mut Vec<u8>) -> Result<(), Error> {
        // HelloRetryRequest reuses the signed session ID from ClientHello1.
        if !self.signed.swap(true, Ordering::Relaxed) {
            (self.sign)(hello).map_err(|error| Error::General(error.to_string()))?;
        }
        Ok(())
    }
}

#[derive(Debug)]
struct SessionIdPlan {
    preset: Option<Arc<dyn ClientHelloCustomizer>>,
    finalizer: Arc<dyn FinalizesClientHello>,
}

impl ClientHelloCustomizer for SessionIdPlan {
    fn build_client_hello_plan(
        &self,
        context: ClientHelloContext<'_>,
    ) -> Result<Option<ClientHelloPlan>, Error> {
        let plan = match &self.preset {
            Some(preset) => preset.build_client_hello_plan(context)?,
            None => None,
        };
        Ok(Some(
            plan.unwrap_or_else(ClientHelloPlan::new)
                .with_finalizer(self.finalizer.clone()),
        ))
    }
}

#[derive(Debug)]
struct CertificatePolicy {
    policy: Arc<dyn rustls::client::danger::ServerCertVerifier>,
    provider: Arc<CryptoProvider>,
}

impl ServerCertVerifier for CertificatePolicy {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        server_name: &ServerName<'_>,
        ocsp_response: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, Error> {
        self.policy
            .verify_server_cert(end_entity, intermediates, server_name, ocsp_response, now)
            .map(|_| ServerCertVerified::assertion())
            .map_err(|error| Error::General(error.to_string()))
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        signature: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        verify_tls12_signature(
            message,
            cert,
            signature,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        signature: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        verify_tls13_signature(
            message,
            cert,
            signature,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.provider
            .signature_verification_algorithms
            .supported_schemes()
    }
}

/// Builds a shaped TLS client with the same certificate policy as the standard client.
pub fn shaped_client_config(
    opts: &TlsClientOptions,
    provider: Arc<CryptoProvider>,
    versions: &[&'static shaped_rustls::SupportedProtocolVersion],
) -> Result<ClientConfig, TlsClientError> {
    shaped_client_config_with_ech(opts, provider, versions, None, None)
}

pub(crate) fn shaped_client_config_with_ech(
    opts: &TlsClientOptions,
    provider: Arc<CryptoProvider>,
    versions: &[&'static shaped_rustls::SupportedProtocolVersion],
    ech: Option<&EchSource>,
    legacy_tls: Option<LegacyClientConfig>,
) -> Result<ClientConfig, TlsClientError> {
    shaped_client_config_with_roots(opts, provider, versions, ech, legacy_tls, None)
}

pub(crate) fn shaped_client_config_with_roots(
    opts: &TlsClientOptions,
    provider: Arc<CryptoProvider>,
    versions: &[&'static shaped_rustls::SupportedProtocolVersion],
    ech: Option<&EchSource>,
    mut legacy_tls: Option<LegacyClientConfig>,
    custom_roots: Option<rustls::RootCertStore>,
) -> Result<ClientConfig, TlsClientError> {
    let builder =
        ClientConfig::builder_with_details(provider.clone(), Arc::new(crate::time::NtpTime));
    let builder = match ech {
        Some(EchSource::Config(bytes)) => {
            let mode = EchConfig::new(
                EchConfigListBytes::from(bytes.as_slice()),
                crate::ech_hpke::shaped_suites(),
            )
            .map_err(tls_error)?;
            builder.with_ech(EchMode::Enable(mode.with_utls_inner_hello()))
        }
        Some(EchSource::Dns(_)) => {
            return Err(CaError::Tls("ECH configuration was not resolved".to_owned()).into());
        }
        None => builder.with_protocol_versions(versions),
    }
    .map_err(tls_error)?;
    let mut custom_roots = custom_roots;
    let builder = if let Some(policy) = custom_certificate_verifier_with_roots(
        opts,
        opts.certificate_name.as_deref(),
        default_crypto_provider(),
        || {
            custom_roots.take().map_or_else(
                || build_root_store(!opts.disable_embed_ca, &opts.custom_ca_pems),
                Ok,
            )
        },
    )? {
        builder
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(CertificatePolicy { policy, provider }))
    } else {
        let roots = custom_roots
            .map_or_else(
                || build_root_store(!opts.disable_embed_ca, &opts.custom_ca_pems),
                Ok,
            )?
            .roots;
        builder.with_root_certificates(shaped_rustls::RootCertStore { roots })
    };
    let mut config = match (&opts.client_cert_pem, &opts.client_key_pem) {
        (Some(cert), Some(key)) if !cert.is_empty() && !key.is_empty() => {
            let (certs, key) = parse_pem_keypair(cert.as_bytes(), key.as_bytes())?;
            let p521 = crate::legacy_tls::P521ClientKey::from_der(&key);
            if let Some(legacy) = &mut legacy_tls {
                legacy.client_auth = Some(crate::legacy_tls::client_identity(
                    &certs,
                    &key,
                    p521.clone(),
                ));
            }
            if let Some(p521) = p521 {
                let certified = p521.certified(certs).map_err(tls_error)?;
                builder.with_client_cert_resolver(Arc::new(SingleCertAndKey::from(certified)))
            } else {
                builder
                    .with_client_auth_cert(certs, key)
                    .map_err(tls_error)?
            }
        }
        _ => builder.with_no_client_auth(),
    };
    config.legacy_tls = legacy_tls;
    config.alpn_protocols = opts
        .alpn
        .iter()
        .map(|protocol| protocol.as_bytes().to_vec())
        .collect();
    config.cert_decompressors.clear();
    config.cert_compressors.clear();
    Ok(config)
}

/// Completes a TLS handshake with a finalized ClientHello and returns the carrier.
/// The carrier must return bytes from at most one TLS record per read.
pub async fn connect_with_finalized_hello<IO>(
    mut carrier: IO,
    opts: &TlsClientOptions,
    server: &str,
    sign: impl Fn(&mut [u8]) -> io::Result<()> + Send + Sync + 'static,
) -> Result<IO, TlsClientError>
where
    IO: AsyncRead + AsyncWrite + Unpin,
{
    let mut config = if opts
        .client_fingerprint
        .as_deref()
        .is_some_and(fingerprint::supported)
    {
        fingerprint::client_config(opts, false, fingerprint::HelloEncoding::Standard)?
    } else {
        let provider = Arc::new(shaped_rustls::crypto::ring::default_provider());
        shaped_client_config(opts, provider, shaped_rustls::DEFAULT_VERSIONS)?
    };
    config.resumption = Resumption::disabled();
    config.client_hello_customizer = Some(Arc::new(SessionIdPlan {
        preset: config.client_hello_customizer.take(),
        finalizer: Arc::new(Finalize {
            sign,
            signed: AtomicBool::new(false),
        }),
    }));
    let name = opts
        .server_name
        .as_deref()
        .filter(|name| !name.is_empty())
        .unwrap_or(server);
    let name = ServerName::try_from(name.to_owned())
        .map_err(|_| TlsClientError::InvalidServerName(name.to_owned()))?;
    let mut connection = ClientConnection::new(Arc::new(config), name).map_err(tls_error)?;

    let mut read = vec![0; 16 * 1024];
    let mut outgoing = Vec::new();
    loop {
        while connection.wants_write() {
            outgoing.clear();
            connection.write_tls(&mut outgoing)?;
            carrier.write_all(&outgoing).await?;
            carrier.flush().await?;
        }
        if !connection.is_handshaking() {
            return Ok(carrier);
        }
        let received = carrier.read(&mut read).await?;
        if received == 0 {
            return Err(io::Error::from(io::ErrorKind::UnexpectedEof).into());
        }
        let mut incoming = &read[..received];
        while !incoming.is_empty() {
            if connection.read_tls(&mut incoming)? == 0 {
                return Err(io::Error::from(io::ErrorKind::UnexpectedEof).into());
            }
            if let Err(error) = connection.process_new_packets() {
                outgoing.clear();
                if connection.write_tls(&mut outgoing).is_ok() {
                    let _ = carrier.write_all(&outgoing).await;
                }
                return Err(tls_error(error));
            }
        }
    }
}

fn tls_error(error: Error) -> TlsClientError {
    CaError::Tls(error.to_string()).into()
}
