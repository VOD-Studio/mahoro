//! TLS abstraction (`rustls` default + optional `utls-boring`), custom CA & certificate
//! fingerprint pinning, and ECHConfigList parser.

// Each rustls backend has distinct verifier traits and signature types. Keep
// certificate policy in the verifier and use its provider for both TLS versions.
macro_rules! provider_signatures {
    ($tls:ident) => {
        fn verify_tls12_signature(
            &self,
            message: &[u8],
            cert: &$tls::pki_types::CertificateDer<'_>,
            signature: &$tls::DigitallySignedStruct,
        ) -> Result<$tls::client::danger::HandshakeSignatureValid, $tls::Error> {
            $tls::crypto::verify_tls12_signature(
                message,
                cert,
                signature,
                &self.provider.signature_verification_algorithms,
            )
        }

        fn verify_tls13_signature(
            &self,
            message: &[u8],
            cert: &$tls::pki_types::CertificateDer<'_>,
            signature: &$tls::DigitallySignedStruct,
        ) -> Result<$tls::client::danger::HandshakeSignatureValid, $tls::Error> {
            $tls::crypto::verify_tls13_signature(
                message,
                cert,
                signature,
                &self.provider.signature_verification_algorithms,
            )
        }

        fn supported_verify_schemes(&self) -> Vec<$tls::SignatureScheme> {
            self.provider
                .signature_verification_algorithms
                .supported_schemes()
        }
    };
}

pub mod ca;
pub mod client;
mod client_hello;
mod ecdsa_sha512;
pub mod fingerprint;
mod kem;
mod legacy_tls;
mod p521_kx;
mod shaped_stream;
mod tls12_cbc;
mod tls12_rc4;
mod tls12_rsa;
mod tls12_sequence;
pub use rustls_shaped as shaped;
pub mod ech;
mod ech_hpke;
pub mod jls;
pub mod masque;
#[cfg(feature = "openssl-ech")]
pub mod openssl_ech;
#[cfg(feature = "openssl-ech")]
pub mod openssl_quic;
pub mod quic;
mod raw_dns_sni;
pub mod reality;
pub mod record_tls;
pub mod server_ech;
pub mod time;

/// Whether the `utls-boring` feature is compiled into this build.
pub const UTLS_BORING_ENABLED: bool = cfg!(feature = "utls-boring");

/// Whether the `openssl-ech` feature is compiled into this build.
pub const OPENSSL_ECH_ENABLED: bool = cfg!(feature = "openssl-ech");

/// Compile-time feature tags exposed for `-v` and `/version`.
#[must_use]
pub fn feature_tags() -> Vec<&'static str> {
    #[cfg(feature = "utls-boring")]
    {
        vec!["with_utls_boring"]
    }
    #[cfg(not(feature = "utls-boring"))]
    {
        Vec::new()
    }
}

pub(crate) trait FallbackStream:
    tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send
{
}

impl<T: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send> FallbackStream for T {}

pub(crate) async fn http_fallback(
    stream: &mut dyn FallbackStream,
    host: &str,
    user_agent: &str,
    alpn_h2: bool,
    delay: Option<std::time::Duration>,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    use rand::RngExt;
    use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};

    let authority = if host.contains(':') {
        format!("[{host}]")
    } else {
        host.to_owned()
    };
    let padding = "0".repeat(rand::rng().random_range(30..62));
    if alpn_h2 {
        let (mut client, connection) = h2::client::handshake(stream).await?;
        let request = http::Request::builder()
            .uri(format!("https://{authority}/"))
            .header(http::header::USER_AGENT, user_agent)
            .header(http::header::COOKIE, format!("padding={padding}"))
            .body(())?;
        let (response, _) = client.send_request(request, true)?;
        tokio::select! {
            _ = connection => {},
            _ = async {
                let _ = response.await;
                if let Some(delay) = delay {
                    tokio::time::sleep(delay).await;
                }
            } => {},
        }
    } else {
        let request = format!(
            "GET / HTTP/1.1\r\nHost: {authority}\r\nUser-Agent: {user_agent}\r\nCookie: padding={padding}\r\nAccept-Encoding: gzip\r\n\r\n"
        );
        stream.write_all(request.as_bytes()).await?;
        stream.flush().await?;
        let mut response = BufReader::new(&mut *stream).take(16 * 1024);
        let mut line = Vec::new();
        while response.read_until(b'\n', &mut line).await? != 0 && line != b"\r\n" {
            line.clear();
        }
        if let Some(delay) = delay {
            tokio::time::sleep(delay).await;
            let _ = stream.shutdown().await;
        } else {
            stream.shutdown().await?;
        }
    }
    Ok(())
}
