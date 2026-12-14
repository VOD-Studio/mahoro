//! Server ECH keys shared by TLS and QUIC. An established HPKE context stays
//! attached to its handshake if a key file is replaced during a retry.

use std::fmt;
use std::sync::{Arc, RwLock};

use hpke::{Deserializable, Kem};
use rustls_jls::crypto::hpke::{EncapsulatedSecret, HpkePrivateKey};
use rustls_jls::internal::msgs::handshake::HpkeSymmetricCipherSuite;
use rustls_jls::server::{OpenedClientHello, ResolvesServerEch};
use zeroize::Zeroizing;

use rustls_jls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls_jls::sign::{CertifiedKey, SingleCertAndKey};

pub use tokio_rustls_jls::{TlsAcceptor, server::TlsStream};

use crate::ca::{CaError, ClientAuthMode, ephemeral_keypair, parse_pem_keypair};
use crate::ech::{EchConfig, parse_ech_config, read_u16_vec};
use crate::ech_hpke::quic_suites;

pub(crate) fn parse_keys<T>(
    bytes: &[u8],
    decode: impl Fn(EchConfig, &[u8]) -> Result<T, CaError>,
) -> Result<Vec<T>, CaError> {
    let footer = b"-----END ECH KEYS-----";
    let invalid = || CaError::Tls("invalid ECH keys pem".to_owned());
    let end = bytes.windows(footer.len()).position(|part| part == footer);
    if end.is_none_or(|end| !matches!(&bytes[end + footer.len()..], b"" | b"\n" | b"\r\n")) {
        return Err(invalid());
    }
    let block = pem::parse(bytes).map_err(|_| invalid())?;
    if block.tag() != "ECH KEYS" {
        return Err(invalid());
    }
    let bytes = Zeroizing::new(block.into_contents());
    let mut data: &[u8] = &bytes;
    let mut keys = Vec::new();
    while !data.is_empty() {
        let private = read_u16_vec(&mut data, "private key")
            .map_err(|_| CaError::Tls("parse ECH keys: error parsing private key".to_owned()))?;
        let raw = read_u16_vec(&mut data, "config")
            .map_err(|_| CaError::Tls("parse ECH keys: error parsing config".to_owned()))?;
        let (config, consumed) =
            parse_ech_config(raw).map_err(|error| CaError::Tls(error.to_string()))?;
        let config = config
            .filter(|_| consumed == raw.len())
            .ok_or_else(|| CaError::Tls("invalid ECHConfig in controller key bundle".to_owned()))?;
        keys.push(decode(config, private)?);
    }
    if keys.is_empty() {
        return Err(CaError::Tls("parse ECH keys: empty ECH keys".to_owned()));
    }
    Ok(keys)
}

struct Key {
    info: Vec<u8>,
    private: HpkePrivateKey,
    kem: u16,
}

impl Key {
    fn new(config: EchConfig, private: &[u8]) -> Result<Self, CaError> {
        use hpke::kem::{
            DhP256HkdfSha256, DhP384HkdfSha384, DhP521HkdfSha512, MlKem768, MlKem768P256,
            MlKem1024, MlKem1024P384, X25519HkdfSha256, XWing,
        };
        fn validate<K: Kem>(secret: &[u8]) -> Result<(), CaError> {
            K::PrivateKey::from_bytes(secret)
                .map(|_| ())
                .map_err(|_| CaError::Tls("invalid ECH private key".into()))
        }
        match config.kem_id {
            X25519HkdfSha256::KEM_ID => validate::<X25519HkdfSha256>(private)?,
            DhP256HkdfSha256::KEM_ID => validate::<DhP256HkdfSha256>(private)?,
            DhP384HkdfSha384::KEM_ID => validate::<DhP384HkdfSha384>(private)?,
            DhP521HkdfSha512::KEM_ID => validate::<DhP521HkdfSha512>(private)?,
            MlKem768::KEM_ID => validate::<MlKem768>(private)?,
            MlKem1024::KEM_ID => validate::<MlKem1024>(private)?,
            XWing::KEM_ID => validate::<XWing>(private)?,
            MlKem768P256::KEM_ID => validate::<MlKem768P256>(private)?,
            MlKem1024P384::KEM_ID => validate::<MlKem1024P384>(private)?,
            kem => return Err(CaError::Tls(format!("unsupported ECH KEM: {kem:#06x}"))),
        }
        let mut info = b"tls ech\0".to_vec();
        info.extend_from_slice(&config.raw);
        Ok(Self {
            info,
            private: private.to_vec().into(),
            kem: config.kem_id,
        })
    }
}

#[derive(Clone)]
pub struct ServerEchKeys(Arc<RwLock<Arc<[Key]>>>);

impl fmt::Debug for ServerEchKeys {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ServerEchKeys").finish_non_exhaustive()
    }
}

impl ServerEchKeys {
    pub fn from_pem(bytes: &[u8]) -> Result<Self, CaError> {
        Ok(Self(Arc::new(RwLock::new(
            parse_keys(bytes, Key::new)?.into(),
        ))))
    }

    /// Parse the entire bundle before switching the keys seen by new handshakes.
    pub fn reload(&self, bytes: &[u8]) -> Result<(), CaError> {
        let next = parse_keys(bytes, Key::new)?;
        *self.0.write().unwrap_or_else(|e| e.into_inner()) = next.into();
        Ok(())
    }
}

impl ResolvesServerEch for ServerEchKeys {
    fn open(
        &self,
        suite: HpkeSymmetricCipherSuite,
        enc: &EncapsulatedSecret,
        aad: &[u8],
        ciphertext: &[u8],
    ) -> Option<OpenedClientHello> {
        // Mihomo's generator uses config_id 0 for every key. A bundle can
        // contain several such entries during rotation, so try each of them.
        let keys = self.0.read().unwrap_or_else(|e| e.into_inner()).clone();
        keys.iter().find_map(|key| {
            let hpke = quic_suites().iter().find(|candidate| {
                let supported = candidate.suite();
                u16::from(supported.kem) == key.kem && supported.sym == suite
            })?;
            let mut opener = hpke.setup_opener(enc, &key.info, &key.private).ok()?;
            let encoded = opener.open(aad, ciphertext).ok()?;
            Some(OpenedClientHello { encoded, opener })
        })
    }
}

/// The certificate identity and ECH keys rotate independently.
pub struct ServerIdentity(Arc<SingleCertAndKey>);

impl ServerIdentity {
    pub fn from_pem(cert: &[u8], key: &[u8]) -> Result<Self, CaError> {
        Self::new(parse_pem_keypair(cert, key)?)
    }

    pub fn ephemeral() -> Result<Self, CaError> {
        Self::new(ephemeral_keypair()?)
    }

    fn new(
        (certs, key): (Vec<CertificateDer<'static>>, PrivateKeyDer<'static>),
    ) -> Result<Self, CaError> {
        let identity =
            CertifiedKey::from_der(certs, key, &rustls_jls::crypto::ring::default_provider())
                .map_err(|error| CaError::Tls(error.to_string()))?;
        Ok(Self(Arc::new(SingleCertAndKey::from(identity))))
    }
}

pub type ServerContext = Arc<rustls_jls::ServerConfig>;

pub fn server_context(
    identity: &ServerIdentity,
    ech: &ServerEchKeys,
    mode: ClientAuthMode,
    client_ca: &[u8],
) -> Result<ServerContext, CaError> {
    proxy_server_context(
        identity,
        ech,
        mode,
        client_ca,
        vec![b"h2".to_vec(), b"http/1.1".to_vec()],
    )
}

pub fn proxy_server_context(
    identity: &ServerIdentity,
    ech: &ServerEchKeys,
    mode: ClientAuthMode,
    client_ca: &[u8],
    alpn: Vec<Vec<u8>>,
) -> Result<ServerContext, CaError> {
    let mut server = crate::quic::build_server_config(
        identity.0.clone(),
        alpn,
        mode,
        client_ca,
        Arc::new(rustls_jls::crypto::ring::default_provider()),
        rustls_jls::DEFAULT_VERSIONS,
    )?;
    server.ech_keys = Some(Arc::new(ech.clone()));
    Ok(Arc::new(server))
}

#[cfg(test)]
mod tests;
