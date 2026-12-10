//! Controller TLS with RFC 9849 ECH and mihomo's ECH key format.

use std::ffi::c_char;
use std::io::Cursor;
use std::ptr::{self, NonNull};

use foreign_types::ForeignTypeRef;
use openssl::bn::{BigNum, BigNumContext};
use openssl::ec::{EcGroup, EcKey, EcPoint};
use openssl::error::ErrorStack;
use openssl::nid::Nid;
use openssl::pkey::{Id, PKey, Private};
use openssl::ssl::{
    AlpnError, SslContext, SslContextBuilder, SslMethod, SslOptions, SslVerifyMode, SslVersion,
    select_next_proto,
};
use openssl::stack::Stack;
use openssl::x509::{X509, store::X509StoreBuilder};
use openssl_sys as ffi;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use zeroize::Zeroizing;

use crate::ca::{CaError, ClientAuthMode, ephemeral_keypair, parse_pem_keypair};
use crate::ech::{parse_ech_config, read_u16_vec};

impl From<ErrorStack> for CaError {
    fn from(error: ErrorStack) -> Self {
        Self::Tls(error.to_string())
    }
}

/// A server certificate chain and the key accepted by the ECH backend.
#[derive(Clone)]
pub struct ServerIdentity {
    chain: Vec<X509>,
    key: PKey<Private>,
}

impl ServerIdentity {
    pub fn from_pem(cert: &[u8], key: &[u8]) -> Result<Self, CaError> {
        let (certificates, key) = parse_pem_keypair(cert, key)?;
        Self::new(certificates, key)
    }

    pub fn ephemeral() -> Result<Self, CaError> {
        let (certificates, key) = ephemeral_keypair()?;
        Self::new(certificates, key)
    }

    fn new(
        certificates: Vec<CertificateDer<'static>>,
        key: PrivateKeyDer<'static>,
    ) -> Result<Self, CaError> {
        let chain = certificates
            .iter()
            .map(|cert| X509::from_der(cert.as_ref()))
            .collect::<Result<_, _>>()?;
        let key = PKey::private_key_from_der(key.secret_der())?;
        Ok(Self { chain, key })
    }
}

struct EchKey {
    key: PKey<Private>,
    config_pem: String,
}

/// Prepared ECH keys. Private keys are held by OpenSSL and are never formatted.
pub struct ServerEchKeys(Vec<EchKey>);

impl ServerEchKeys {
    pub fn from_pem(bytes: &[u8]) -> Result<Self, CaError> {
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
            let private = read_u16_vec(&mut data, "private key").map_err(|_| {
                CaError::Tls("parse ECH keys: error parsing private key".to_owned())
            })?;
            let raw = read_u16_vec(&mut data, "config")
                .map_err(|_| CaError::Tls("parse ECH keys: error parsing config".to_owned()))?;
            let (config, consumed) =
                parse_ech_config(raw).map_err(|error| CaError::Tls(error.to_string()))?;
            let config = config.filter(|_| consumed == raw.len()).ok_or_else(|| {
                CaError::Tls("invalid ECHConfig in controller key bundle".to_owned())
            })?;
            let key = private_key(config.kem_id, private)?;
            let size = u16::try_from(raw.len()).map_err(|error| CaError::Tls(error.to_string()))?;
            let mut list = size.to_be_bytes().to_vec();
            list.extend_from_slice(raw);
            let config_pem = pem::encode(&pem::Pem::new("ECHCONFIG", list));
            keys.push(EchKey { key, config_pem });
        }
        if keys.is_empty() {
            return Err(CaError::Tls("parse ECH keys: empty ECH keys".to_owned()));
        }
        Ok(Self(keys))
    }
}

fn private_key(kem: u16, private: &[u8]) -> Result<PKey<Private>, CaError> {
    let group = match kem {
        0x0010 => Nid::X9_62_PRIME256V1,
        0x0011 => Nid::SECP384R1,
        0x0012 => Nid::SECP521R1,
        0x0020 => return Ok(PKey::private_key_from_raw_bytes(private, Id::X25519)?),
        0x0021 => return Ok(PKey::private_key_from_raw_bytes(private, Id::X448)?),
        _ => return Err(CaError::Tls(format!("unsupported ECH KEM: {kem:#06x}"))),
    };
    let group = EcGroup::from_curve_name(group)?;
    let private = BigNum::from_slice(private)?;
    let mut public = EcPoint::new(&group)?;
    let mut context = BigNumContext::new()?;
    public.mul_generator2(&group, &private, &mut context)?;
    let key = EcKey::from_private_components(&group, &private, &public)?;
    key.check_key()?;
    Ok(PKey::from_ec_key(key)?)
}

/// Configures TLS clients with and without ECH on the same controller listener.
pub fn server_context(
    identity: &ServerIdentity,
    ech: &ServerEchKeys,
    mode: ClientAuthMode,
    client_ca: &[u8],
) -> Result<SslContext, CaError> {
    build_context(identity, ech, mode, client_ca, Some(b"\x02h2\x08http/1.1"))
}

/// Builds ECH for the HTTP proxy, whose listener does not advertise ALPN.
pub fn proxy_server_context(
    identity: &ServerIdentity,
    ech: &ServerEchKeys,
    mode: ClientAuthMode,
    client_ca: &[u8],
    alpn: Option<&'static [u8]>,
) -> Result<SslContext, CaError> {
    build_context(identity, ech, mode, client_ca, alpn)
}

fn build_context(
    identity: &ServerIdentity,
    ech: &ServerEchKeys,
    mode: ClientAuthMode,
    client_ca: &[u8],
    alpn: Option<&'static [u8]>,
) -> Result<SslContext, CaError> {
    let mut ctx = context_builder(identity, ech, mode, client_ca)?;
    if let Some(alpn) = alpn {
        ctx.set_alpn_select_callback(move |_, client_protocols| {
            select_next_proto(alpn, client_protocols).ok_or(AlpnError::NOACK)
        });
    }
    Ok(ctx.build())
}

pub fn quic_server_context(
    identity: &ServerIdentity,
    ech: &ServerEchKeys,
    mode: ClientAuthMode,
    client_ca: &[u8],
    alpn: Vec<String>,
) -> Result<SslContext, CaError> {
    if alpn.iter().any(|value| !(1..=255).contains(&value.len())) {
        return Err(CaError::Tls("invalid QUIC ALPN protocol length".to_owned()));
    }
    let mut ctx = context_builder(identity, ech, mode, client_ca)?;
    ctx.set_min_proto_version(Some(SslVersion::TLS1_3))?;
    ctx.set_ciphersuites(
        "TLS_AES_128_GCM_SHA256:TLS_AES_256_GCM_SHA384:TLS_CHACHA20_POLY1305_SHA256",
    )?;
    ctx.set_alpn_select_callback(move |_, offered| {
        for expected in &alpn {
            let mut remaining = offered;
            while let Some((&length, wire)) = remaining.split_first() {
                let (protocol, next) = wire
                    .split_at_checked(usize::from(length))
                    .ok_or(AlpnError::ALERT_FATAL)?;
                if expected.as_bytes() == protocol {
                    return Ok(protocol);
                }
                remaining = next;
            }
        }
        Err(AlpnError::ALERT_FATAL)
    });
    Ok(ctx.build())
}

fn context_builder(
    identity: &ServerIdentity,
    ech: &ServerEchKeys,
    mode: ClientAuthMode,
    client_ca: &[u8],
) -> Result<SslContextBuilder, CaError> {
    let mut ctx = SslContextBuilder::new(SslMethod::tls_server())?;
    ctx.set_min_proto_version(Some(SslVersion::TLS1_2))?;
    // SSL_OP_ECH_TRIALDECRYPT. mihomo's generator gives every published key config ID 0.
    ctx.set_options(SslOptions::from_bits_retain(1 << 38));
    let (leaf, intermediates) = identity
        .chain
        .split_first()
        .ok_or_else(|| CaError::InvalidCertificate("no certificates found in PEM".to_owned()))?;
    ctx.set_certificate(leaf)?;
    ctx.set_private_key(&identity.key)?;
    ctx.check_private_key()?;
    for certificate in intermediates {
        ctx.add_extra_chain_cert(certificate.clone())?;
    }
    set_client_auth(&mut ctx, mode, client_ca)?;
    configure_ech(&ctx, ech)?;
    Ok(ctx)
}

fn set_client_auth(
    ctx: &mut SslContextBuilder,
    mode: ClientAuthMode,
    client_ca: &[u8],
) -> Result<(), CaError> {
    let flags = match mode {
        ClientAuthMode::None => SslVerifyMode::NONE,
        ClientAuthMode::RequireAny | ClientAuthMode::RequireAndVerify => {
            SslVerifyMode::PEER | SslVerifyMode::FAIL_IF_NO_PEER_CERT
        }
        _ => SslVerifyMode::PEER,
    };
    if mode.verifies_chain() {
        let mut roots = X509StoreBuilder::new()?;
        let mut names = Stack::new()?;
        for certificate in rustls_pemfile::certs(&mut Cursor::new(client_ca)).flatten() {
            if let Ok(certificate) = X509::from_der(certificate.as_ref()) {
                names.push(certificate.subject_name().to_owned()?)?;
                roots.add_cert(certificate)?;
            }
        }
        ctx.set_client_ca_list(names);
        ctx.set_cert_store(roots.build());
        ctx.set_verify(flags);
    } else if mode == ClientAuthMode::None {
        ctx.set_verify(flags);
    } else {
        ctx.set_verify_callback(flags, |_, _| true);
    }
    Ok(())
}

// openssl-sys does not bind the OpenSSL 4 ECH functions yet.
#[expect(
    unsafe_code,
    reason = "OpenSSL 4 supplies the ECH store through its C API"
)]
mod ech_api {
    use super::{c_char, ffi};

    pub enum Store {}

    unsafe extern "C" {
        pub fn OSSL_ECHSTORE_new(ctx: *mut ffi::OSSL_LIB_CTX, propq: *const c_char) -> *mut Store;
        pub fn OSSL_ECHSTORE_free(store: *mut Store);
        pub fn OSSL_ECHSTORE_set1_key_and_read_pem(
            store: *mut Store,
            key: *mut ffi::EVP_PKEY,
            input: *mut ffi::BIO,
            for_retry: std::ffi::c_int,
        ) -> std::ffi::c_int;
        pub fn SSL_CTX_set1_echstore(
            context: *mut ffi::SSL_CTX,
            store: *mut Store,
        ) -> std::ffi::c_int;
    }
}

struct Store(NonNull<ech_api::Store>);
struct Bio(NonNull<ffi::BIO>);

impl Drop for Store {
    #[expect(unsafe_code, reason = "the OpenSSL ECH store owns its C allocation")]
    fn drop(&mut self) {
        // SAFETY: this guard owns the store returned by OSSL_ECHSTORE_new.
        unsafe { ech_api::OSSL_ECHSTORE_free(self.0.as_ptr()) };
    }
}

impl Drop for Bio {
    #[expect(
        unsafe_code,
        reason = "OpenSSL requires BIO_free_all for this allocation"
    )]
    fn drop(&mut self) {
        // SAFETY: this guard owns the BIO returned by BIO_new_mem_buf.
        unsafe { ffi::BIO_free_all(self.0.as_ptr()) };
    }
}

#[expect(
    unsafe_code,
    reason = "bind the prepared ECH keys to the OpenSSL server context"
)]
fn configure_ech(ctx: &SslContextBuilder, keys: &ServerEchKeys) -> Result<(), CaError> {
    // SAFETY: null arguments select the OpenSSL default library context.
    let store = unsafe { ech_api::OSSL_ECHSTORE_new(ptr::null_mut(), ptr::null()) };
    let store = Store(NonNull::new(store).ok_or_else(ErrorStack::get)?);
    for entry in &keys.0 {
        let bytes = entry.config_pem.as_bytes();
        let size = i32::try_from(bytes.len()).map_err(|error| CaError::Tls(error.to_string()))?;
        // SAFETY: the borrowed PEM outlives the memory BIO.
        let input = unsafe { ffi::BIO_new_mem_buf(bytes.as_ptr().cast(), size) };
        let input = Bio(NonNull::new(input).ok_or_else(ErrorStack::get)?);
        // SAFETY: all three pointers remain valid during the call. The store retains its key.
        let result = unsafe {
            ech_api::OSSL_ECHSTORE_set1_key_and_read_pem(
                store.0.as_ptr(),
                ForeignTypeRef::as_ptr(&*entry.key),
                input.0.as_ptr(),
                0,
            )
        };
        if result != 1 {
            return Err(ErrorStack::get().into());
        }
    }
    // SAFETY: ctx owns its SSL_CTX and OpenSSL copies the configured store.
    if unsafe { ech_api::SSL_CTX_set1_echstore(ctx.as_ptr(), store.0.as_ptr()) } != 1 {
        return Err(ErrorStack::get().into());
    }
    Ok(())
}
