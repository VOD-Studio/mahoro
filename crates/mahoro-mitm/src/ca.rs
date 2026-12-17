//! Root CA generation, PEM loading, atomic persistence, and reload-safe storage.

use std::fmt;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use mahoro_tls::ca::{calculate_fingerprint, parse_pem_keypair};
use rcgen::{
    BasicConstraints, CertificateParams, DistinguishedName, DnType, IsCa, Issuer, KeyIdMethod,
    KeyPair, KeyUsagePurpose, PKCS_ECDSA_P256_SHA256, PublicKeyData, SerialNumber,
};
use tempfile::Builder as TempFileBuilder;
use time::{Duration, OffsetDateTime};
use tokio::sync::watch;

use crate::MitmError;

/// Default Root CA certificate filename under the Mahoro home directory (`-d`).
pub const DEFAULT_CA_CERT_FILENAME: &str = "mitm-ca.crt";

/// Default Root CA private key filename under the Mahoro home directory (`-d`).
pub const DEFAULT_CA_KEY_FILENAME: &str = "mitm-ca.key";

const ROOT_CA_BACKDATE_DAYS: i64 = 1;
const ROOT_CA_VALIDITY_DAYS: i64 = 3650;

/// Source of a PEM-encoded certificate or private key.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PemSource {
    /// Inline PEM block embedded directly in configuration.
    Inline(String),
    /// Path to a PEM file on disk.
    File(PathBuf),
}

impl PemSource {
    /// Classifies `value` as inline PEM if any line begins with `-----BEGIN `,
    /// otherwise resolves it relative to `home`.
    pub fn from_config(home: &Path, value: &str) -> Result<Self, MitmError> {
        if value
            .lines()
            .any(|line| line.trim_start().starts_with("-----BEGIN "))
        {
            return Ok(Self::Inline(value.to_owned()));
        }
        if value.trim().is_empty() {
            return Err(MitmError::InvalidConfig("PEM path is empty".to_owned()));
        }
        let path = std::path::absolute(home.join(value))
            .map_err(|error| MitmError::Io(format!("resolve PEM path {value:?}: {error}")))?;
        Ok(Self::File(path))
    }

    /// Reads the PEM text from memory or disk.
    pub fn read_to_string(&self) -> Result<String, MitmError> {
        match self {
            Self::Inline(pem) => Ok(pem.clone()),
            Self::File(path) => fs::read_to_string(path)
                .map_err(|error| MitmError::Io(format!("read {}: {error}", path.display()))),
        }
    }

    /// Returns the filesystem path when this source is file-backed.
    #[must_use]
    pub fn file_path(&self) -> Option<&Path> {
        match self {
            Self::Inline(_) => None,
            Self::File(path) => Some(path.as_path()),
        }
    }
}

/// Validated Root CA certificate and matching private key.
pub struct RootCa {
    cert_pem: String,
    cert_der: Vec<u8>,
    key_pem: String,
    fingerprint_sha256: String,
    common_name: String,
}

impl fmt::Debug for RootCa {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RootCa")
            .field("common_name", &self.common_name)
            .field("fingerprint_sha256", &self.fingerprint_sha256)
            .field("key_pem", &"[REDACTED]")
            .finish_non_exhaustive()
    }
}

impl RootCa {
    /// Generates a new ECDSA P-256 Root CA with `CA:TRUE, pathlen:0`,
    /// `keyCertSign`/`cRLSign`, SKI, unique Common Name, and 10-year validity.
    pub fn generate() -> Result<Self, MitmError> {
        let key_pair = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256)
            .map_err(|error| MitmError::Crypto(format!("generate ECDSA P-256 key: {error}")))?;

        let mut id_bytes = [0u8; 4];
        getrandom::fill(&mut id_bytes)
            .map_err(|error| MitmError::Crypto(format!("generate Root CA ID: {error}")))?;
        let common_name = format!("Mahoro MITM Root CA ({})", hex::encode(id_bytes));

        let serial_number = random_serial_number()?;

        let now = OffsetDateTime::now_utc();
        let mut params = CertificateParams::default();
        let mut dn = DistinguishedName::new();
        dn.push(DnType::OrganizationName, "Mahoro");
        dn.push(DnType::CommonName, &common_name);
        params.distinguished_name = dn;
        params.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
        params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
        params.key_identifier_method = KeyIdMethod::Sha256;
        params.serial_number = Some(serial_number);
        params.not_before = now - Duration::days(ROOT_CA_BACKDATE_DAYS);
        params.not_after = now + Duration::days(ROOT_CA_VALIDITY_DAYS);

        let cert = params
            .self_signed(&key_pair)
            .map_err(|error| MitmError::Crypto(format!("self-sign Root CA: {error}")))?;

        let cert_der = cert.der().to_vec();
        let cert_pem = cert.pem();
        let key_pem = key_pair.serialize_pem();
        let fingerprint_sha256 = calculate_fingerprint(&cert_der);

        Ok(Self {
            cert_pem,
            cert_der,
            key_pem,
            fingerprint_sha256,
            common_name,
        })
    }

    /// Parses and validates a PEM-encoded Root CA certificate and matching private key.
    pub fn from_pem(cert_pem: &str, key_pem: &str) -> Result<Self, MitmError> {
        let (certs, _rustls_key) = parse_pem_keypair(cert_pem.as_bytes(), key_pem.as_bytes())
            .map_err(|error| MitmError::Certificate(error.to_string()))?;
        let cert_der = certs[0].to_vec();

        let (rem, parsed) = x509_parser::parse_x509_certificate(&cert_der)
            .map_err(|error| MitmError::Certificate(format!("parse X.509 certificate: {error}")))?;
        if !rem.is_empty() {
            return Err(MitmError::Certificate(
                "trailing data after X.509 certificate".to_owned(),
            ));
        }
        if !parsed.is_ca() {
            return Err(MitmError::Certificate(
                "certificate is not a CA (missing BasicConstraints CA:TRUE)".to_owned(),
            ));
        }

        let key_pair = KeyPair::from_pem(key_pem)
            .map_err(|error| MitmError::Certificate(format!("parse private key: {error}")))?;
        let expected_spki = key_pair.subject_public_key_info();
        if parsed.public_key().raw != expected_spki.as_slice() {
            return Err(MitmError::Certificate(
                "private key does not match certificate public key".to_owned(),
            ));
        }

        // Verify rcgen can construct an issuer from the PEM pair.
        Issuer::from_ca_cert_pem(cert_pem, key_pair).map_err(|error| {
            MitmError::Certificate(format!("load Root CA signing parameters: {error}"))
        })?;

        let common_name = parsed
            .subject()
            .iter_common_name()
            .next()
            .and_then(|attr| attr.as_str().ok())
            .unwrap_or_default()
            .to_owned();
        let fingerprint_sha256 = calculate_fingerprint(&cert_der);

        Ok(Self {
            cert_pem: cert_pem.to_owned(),
            cert_der,
            key_pem: key_pem.to_owned(),
            fingerprint_sha256,
            common_name,
        })
    }

    /// Loads and validates a Root CA from inline or file-backed PEM sources.
    pub fn from_sources(cert: &PemSource, key: &PemSource) -> Result<Self, MitmError> {
        let cert_pem = cert.read_to_string()?;
        let key_pem = key.read_to_string()?;
        Self::from_pem(&cert_pem, &key_pem)
    }

    /// Loads an existing Root CA when both files exist, or generates and persists a new one
    /// when neither exists. Returns `(ca, generated)`.
    pub fn load_or_generate(cert_path: &Path, key_path: &Path) -> Result<(Self, bool), MitmError> {
        let cert_exists = cert_path
            .try_exists()
            .map_err(|error| MitmError::Io(format!("stat {}: {error}", cert_path.display())))?;
        let key_exists = key_path
            .try_exists()
            .map_err(|error| MitmError::Io(format!("stat {}: {error}", key_path.display())))?;

        match (cert_exists, key_exists) {
            (true, true) => {
                let ca = Self::from_sources(
                    &PemSource::File(cert_path.to_owned()),
                    &PemSource::File(key_path.to_owned()),
                )?;
                Ok((ca, false))
            }
            (false, false) => {
                let ca = Self::generate()?;
                ca.write_to_files(cert_path, key_path, false)?;
                Ok((ca, true))
            }
            (true, false) => Err(MitmError::Certificate(format!(
                "Root CA certificate exists at {} but private key {} is missing",
                cert_path.display(),
                key_path.display()
            ))),
            (false, true) => Err(MitmError::Certificate(format!(
                "Root CA private key exists at {} but certificate {} is missing",
                key_path.display(),
                cert_path.display()
            ))),
        }
    }

    /// Atomically writes the certificate (`0644` on Unix) and private key (`0600` on Unix).
    pub fn write_to_files(
        &self,
        cert_path: &Path,
        key_path: &Path,
        overwrite: bool,
    ) -> Result<(), MitmError> {
        if !overwrite {
            for path in [cert_path, key_path] {
                if path
                    .try_exists()
                    .map_err(|error| MitmError::Io(format!("stat {}: {error}", path.display())))?
                {
                    return Err(MitmError::Io(format!(
                        "{} already exists (pass --force to overwrite)",
                        path.display()
                    )));
                }
            }
        }
        write_atomic(key_path, self.key_pem.as_bytes(), true, overwrite)?;
        write_atomic(cert_path, self.cert_pem.as_bytes(), false, overwrite)?;
        Ok(())
    }

    /// PEM-encoded Root CA certificate.
    #[must_use]
    pub fn cert_pem(&self) -> &str {
        &self.cert_pem
    }

    /// DER-encoded Root CA certificate.
    #[must_use]
    pub fn cert_der(&self) -> &[u8] {
        &self.cert_der
    }

    /// PEM-encoded Root CA private key.
    #[must_use]
    pub fn key_pem(&self) -> &str {
        &self.key_pem
    }

    /// Lowercase 64-character hexadecimal SHA-256 fingerprint of the DER certificate.
    #[must_use]
    pub fn fingerprint_sha256(&self) -> &str {
        &self.fingerprint_sha256
    }

    /// Subject Common Name of the Root CA certificate.
    #[must_use]
    pub fn common_name(&self) -> &str {
        &self.common_name
    }

    /// Builds an `rcgen::Issuer` for signing Leaf Certificates with this Root CA.
    pub fn to_rcgen_issuer(&self) -> Result<Issuer<'static, KeyPair>, MitmError> {
        let key_pair = KeyPair::from_pem(&self.key_pem)
            .map_err(|error| MitmError::Certificate(format!("parse private key: {error}")))?;
        Issuer::from_ca_cert_pem(&self.cert_pem, key_pair).map_err(|error| {
            MitmError::Certificate(format!("load Root CA signing parameters: {error}"))
        })
    }

    fn same_identity(&self, other: &Self) -> bool {
        self.cert_der == other.cert_der && self.key_pem == other.key_pem
    }
}

/// Generates a random, strictly positive, non-zero 128-bit X.509 serial number.
pub(crate) fn random_serial_number() -> Result<SerialNumber, MitmError> {
    let mut serial_bytes = [0u8; 16];
    getrandom::fill(&mut serial_bytes)
        .map_err(|error| MitmError::Crypto(format!("generate serial number: {error}")))?;
    serial_bytes[0] &= 0x7f;
    if serial_bytes.iter().all(|&byte| byte == 0) {
        serial_bytes[15] = 1;
    }
    Ok(SerialNumber::from_slice(&serial_bytes))
}

fn write_atomic(path: &Path, data: &[u8], secret: bool, overwrite: bool) -> Result<(), MitmError> {
    let parent = match path.parent() {
        Some(dir) if !dir.as_os_str().is_empty() => dir,
        _ => Path::new("."),
    };
    fs::create_dir_all(parent).map_err(|error| {
        MitmError::Io(format!("create directory {}: {error}", parent.display()))
    })?;

    let mut temp = TempFileBuilder::new()
        .prefix(".mahoro-mitm-")
        .tempfile_in(parent)
        .map_err(|error| {
            MitmError::Io(format!(
                "create temporary file in {}: {error}",
                parent.display()
            ))
        })?;

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = if secret { 0o600 } else { 0o644 };
        temp.as_file()
            .set_permissions(fs::Permissions::from_mode(mode))
            .map_err(|error| {
                MitmError::Io(format!(
                    "set permissions on temporary file for {}: {error}",
                    path.display()
                ))
            })?;
    }
    #[cfg(not(unix))]
    let _ = secret;

    temp.write_all(data)
        .and_then(|()| temp.as_file().sync_all())
        .map_err(|error| MitmError::Io(format!("write {}: {error}", path.display())))?;

    if overwrite {
        temp.persist(path).map_err(|error| {
            MitmError::Io(format!("persist {}: {}", path.display(), error.error))
        })?;
    } else {
        temp.persist_noclobber(path).map_err(|error| {
            MitmError::Io(format!("persist {}: {}", path.display(), error.error))
        })?;
    }
    Ok(())
}

/// Snapshot of the active Root CA and its monotonic reload generation.
#[derive(Clone, Debug)]
pub struct RootCaSnapshot {
    /// Active Root CA signing identity.
    pub ca: Arc<RootCa>,
    /// Monotonically increasing generation (starts at 1; increments only on material change).
    pub generation: u64,
}

/// Thread-safe holder for the active Root CA with change notifications for Leaf Certificate caches.
pub struct RootCaStore {
    update_lock: Mutex<()>,
    tx: watch::Sender<RootCaSnapshot>,
}

impl RootCaStore {
    /// Creates a new store seeded with `initial` at generation 1.
    #[must_use]
    pub fn new(initial: Arc<RootCa>) -> Self {
        let (tx, _rx) = watch::channel(RootCaSnapshot {
            ca: initial,
            generation: 1,
        });
        Self {
            update_lock: Mutex::new(()),
            tx,
        }
    }

    /// Returns the currently active Root CA snapshot.
    #[must_use]
    pub fn current(&self) -> RootCaSnapshot {
        self.tx.borrow().clone()
    }

    /// Returns the current monotonic reload generation.
    #[must_use]
    pub fn generation(&self) -> u64 {
        self.tx.borrow().generation
    }

    /// Replaces the active Root CA if its certificate or private key changed.
    ///
    /// Returns `Some(snapshot)` when updated, or `None` for an identical identity.
    pub fn replace(&self, next: Arc<RootCa>) -> Option<RootCaSnapshot> {
        let _guard = self
            .update_lock
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let current = self.tx.borrow().clone();
        if current.ca.same_identity(&next) {
            return None;
        }
        let snapshot = RootCaSnapshot {
            ca: next,
            generation: current.generation + 1,
        };
        self.tx.send_replace(snapshot.clone());
        Some(snapshot)
    }

    /// Subscribes to Root CA rotations so downstream Leaf Certificate caches can flush.
    #[must_use]
    pub fn subscribe(&self) -> watch::Receiver<RootCaSnapshot> {
        self.tx.subscribe()
    }
}
