//! Age encryption/decryption and CLI subcommand (`age keygen/keygen-pq/convert/decrypt/encrypt`).
//!
//! Ported from `reference/mihomo/component/age/age.go`. Supports both classical X25519
//! (`age1...` / `AGE-SECRET-KEY-1...`) and post-quantum hybrid ML-KEM-768+X25519
//! (`age1pq1...` / `AGE-SECRET-KEY-PQ-1...`) identities with full interoperability with
//! `github.com/metacubex/age`.

mod identities;

use std::borrow::Cow;
use std::fmt;
use std::io::{self, BufReader, Cursor, Read, Write};
use std::sync::{OnceLock, RwLock};

use age::armor::{ArmoredReader, ArmoredWriter, Format};
use age::secrecy::ExposeSecret;
use age::{Decryptor, Encryptor, IdentityFile, Recipient};
use mahoro_common::local_time;

/// PEM armor header identifying an age-encrypted file (`armor.Header` in Go).
pub const FILE_HEADER: &str = "-----BEGIN AGE ENCRYPTED FILE-----";

static GLOBAL_SECRET_KEYS: OnceLock<RwLock<Vec<String>>> = OnceLock::new();

fn global_keys_lock() -> &'static RwLock<Vec<String>> {
    GLOBAL_SECRET_KEYS.get_or_init(|| RwLock::new(Vec::new()))
}

/// Errors produced by [`crate::age`] operations.
#[derive(Debug)]
pub enum AgeError {
    /// Invalid key or recipient string.
    InvalidKey(String),
    /// Encryption failed.
    Encrypt(String),
    /// Decryption failed.
    Decrypt(String),
    /// CLI usage error.
    Usage(&'static str),
    /// Underlying I/O error.
    Io(io::Error),
}

impl fmt::Display for AgeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidKey(msg) | Self::Encrypt(msg) | Self::Decrypt(msg) => f.write_str(msg),
            Self::Usage(msg) => f.write_str(msg),
            Self::Io(e) => write!(f, "{e}"),
        }
    }
}

impl std::error::Error for AgeError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io(e) => Some(e),
            _ => None,
        }
    }
}

impl From<io::Error> for AgeError {
    fn from(err: io::Error) -> Self {
        Self::Io(err)
    }
}

fn parse_identities(
    secret_key: &str,
) -> Result<Vec<Box<dyn age::Identity + Send + Sync>>, AgeError> {
    let id_file = IdentityFile::from_buffer(BufReader::new(Cursor::new(secret_key.as_bytes())))
        .map_err(|e| AgeError::InvalidKey(e.to_string()))?;
    id_file
        .into_identities()
        .map_err(|e| AgeError::InvalidKey(e.to_string()))
}

#[expect(
    deprecated,
    reason = "mihomo compatibility requires classical X25519 age recipients alongside PQ"
)]
fn parse_recipients(public_key: &str) -> Result<Vec<Box<dyn Recipient + Send>>, AgeError> {
    let mut recipients: Vec<Box<dyn Recipient + Send>> = Vec::new();
    for raw_line in public_key.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if let Ok(r) = line.parse::<age::x25519::Recipient>() {
            recipients.push(Box::new(r));
        } else if let Ok(r) = line.parse::<age::pq::Recipient>() {
            recipients.push(Box::new(r));
        } else {
            return Err(AgeError::InvalidKey(format!(
                "invalid age recipient: {line}"
            )));
        }
    }
    if recipients.is_empty() {
        return Err(AgeError::InvalidKey(
            "no recipients found in input".to_owned(),
        ));
    }
    Ok(recipients)
}

/// Converts one or more age secret key strings into their corresponding public recipient strings.
pub fn to_public_keys<S: AsRef<str>>(secret_keys: &[S]) -> Result<Vec<String>, AgeError> {
    let mut public_keys = Vec::new();
    for secret_key in secret_keys {
        let id_file =
            IdentityFile::from_buffer(BufReader::new(Cursor::new(secret_key.as_ref().as_bytes())))
                .map_err(|e| AgeError::InvalidKey(e.to_string()))?;
        let mut out = Vec::new();
        id_file
            .write_recipients_file(&mut out)
            .map_err(|e| AgeError::InvalidKey(e.to_string()))?;
        let text = String::from_utf8(out).map_err(|e| AgeError::InvalidKey(e.to_string()))?;
        for line in text.lines() {
            if !line.is_empty() {
                public_keys.push(line.to_owned());
            }
        }
    }
    Ok(public_keys)
}

/// Replaces the process-wide global secret keys used as fallback by [`decrypt_bytes`].
pub fn set_global_secret_keys<S: Into<String>>(secret_keys: impl IntoIterator<Item = S>) {
    if let Ok(mut guard) = global_keys_lock().write() {
        guard.clear();
        guard.extend(secret_keys.into_iter().map(Into::into));
    }
}

/// Validates that every provided string parses as valid age secret identities.
pub fn verify_secret_keys<S: AsRef<str>>(secret_keys: &[S]) -> Result<(), AgeError> {
    for secret_key in secret_keys {
        identities::verify(secret_key.as_ref())?;
    }
    Ok(())
}

/// Validates that every provided string parses as valid age public recipients.
pub fn verify_public_keys<S: AsRef<str>>(public_keys: &[S]) -> Result<(), AgeError> {
    for public_key in public_keys {
        let _ = parse_recipients(public_key.as_ref())?;
    }
    Ok(())
}

/// Decrypts age-armored `data`. If `data` does not start with [`FILE_HEADER`], returns `data` unchanged.
pub fn decrypt_bytes<'a, S: AsRef<str>>(
    data: &'a [u8],
    secret_keys: &[S],
) -> Result<Cow<'a, [u8]>, AgeError> {
    if !data.starts_with(FILE_HEADER.as_bytes()) {
        return Ok(Cow::Borrowed(data));
    }

    let mut identities: Vec<Box<dyn age::Identity + Send + Sync>> = Vec::new();
    for secret_key in secret_keys {
        let s = secret_key.as_ref();
        if s.is_empty() {
            continue;
        }
        identities.extend(parse_identities(s)?);
    }

    if let Ok(guard) = global_keys_lock().read() {
        for secret_key in guard.iter() {
            identities.extend(parse_identities(secret_key)?);
        }
    }

    let armored = ArmoredReader::new(Cursor::new(data));
    let decryptor = Decryptor::new(armored).map_err(|e| AgeError::Decrypt(e.to_string()))?;
    let mut reader = decryptor
        .decrypt(identities.iter().map(|i| i.as_ref() as &dyn age::Identity))
        .map_err(|e| AgeError::Decrypt(e.to_string()))?;
    let mut plain = Vec::new();
    reader.read_to_end(&mut plain)?;
    Ok(Cow::Owned(plain))
}

/// Encrypts `data` into age ASCII-armored format for one or more public recipient strings.
pub fn encrypt_bytes<S: AsRef<str>>(data: &[u8], public_keys: &[S]) -> Result<Vec<u8>, AgeError> {
    let mut recipients: Vec<Box<dyn Recipient + Send>> = Vec::new();
    for pk in public_keys {
        recipients.extend(parse_recipients(pk.as_ref())?);
    }
    let encryptor =
        Encryptor::with_recipients(recipients.iter().map(|r| r.as_ref() as &dyn Recipient))
            .map_err(|e| AgeError::Encrypt(e.to_string()))?;

    let mut out = Vec::new();
    let armor_writer = ArmoredWriter::wrap_output(&mut out, Format::AsciiArmor)
        .map_err(|e| AgeError::Encrypt(e.to_string()))?;
    let mut writer = encryptor
        .wrap_output(armor_writer)
        .map_err(|e| AgeError::Encrypt(e.to_string()))?;
    writer.write_all(data)?;
    let armor_writer = writer.finish()?;
    armor_writer.finish()?;
    Ok(out)
}

/// Generates a classical X25519 `(secret_key, public_key)` age key pair.
#[expect(
    deprecated,
    reason = "mihomo compatibility requires classical `age keygen` X25519 key generation"
)]
#[must_use]
pub fn gen_x25519_key_pair() -> (String, String) {
    let identity = age::x25519::Identity::generate();
    let public = identity.to_public().to_string();
    let secret = identity.to_string().expose_secret().to_owned();
    (secret, public)
}

/// Generates a post-quantum hybrid ML-KEM-768+X25519 `(secret_key, public_key)` age key pair.
#[must_use]
pub fn gen_hybrid_key_pair() -> (String, String) {
    let identity = age::pq::Identity::generate();
    let public = identity.to_public().to_string();
    let secret = identity.to_string().expose_secret().to_owned();
    (secret, public)
}

/// Executes the `age` CLI subcommand (`keygen | keygen-pq | convert | decrypt | encrypt`).
pub fn run_cli(args: &[String]) -> Result<(), AgeError> {
    let Some(sub) = args.first().map(String::as_str) else {
        return Err(AgeError::Usage(
            "Using: age keygen/keygen-pq/convert/decrypt/encrypt",
        ));
    };

    match sub {
        "keygen" => {
            let (secret, public) = gen_x25519_key_pair();
            let now = local_time::rfc3339_now_seconds();
            println!("# created: {now}");
            println!("# public key: {public}");
            println!("{secret}");
            Ok(())
        }
        "keygen-pq" => {
            let (secret, public) = gen_hybrid_key_pair();
            let now = local_time::rfc3339_now_seconds();
            println!("# created: {now}");
            println!("# public key: {public}");
            println!("{secret}");
            Ok(())
        }
        "convert" => {
            let Some(secret_key) = args.get(1) else {
                return Err(AgeError::Usage("Using: age convert <secret_key>"));
            };
            let public_keys = to_public_keys(&[secret_key])?;
            if public_keys.is_empty() {
                return Err(AgeError::InvalidKey(
                    "no public keys found in the input".to_owned(),
                ));
            }
            for pk in public_keys {
                println!("{pk}");
            }
            Ok(())
        }
        "decrypt" => {
            if args.len() < 4 {
                return Err(AgeError::Usage(
                    "Using: age decrypt <secret_key> <source_file> <target_file>",
                ));
            }
            let data = read_arg_or_stdin(&args[2])?;
            let result = decrypt_bytes(&data, &[&args[1]])?;
            write_arg_or_stdout(&args[3], &result)?;
            Ok(())
        }
        "encrypt" => {
            if args.len() < 4 {
                return Err(AgeError::Usage(
                    "Using: age encrypt <public_key> <source_file> <target_file>",
                ));
            }
            let data = read_arg_or_stdin(&args[2])?;
            let result = encrypt_bytes(&data, &[&args[1]])?;
            write_arg_or_stdout(&args[3], &result)?;
            Ok(())
        }
        _ => Ok(()),
    }
}

fn read_arg_or_stdin(path: &str) -> io::Result<Vec<u8>> {
    if path == "-" {
        let mut buf = Vec::new();
        io::stdin().read_to_end(&mut buf)?;
        Ok(buf)
    } else {
        std::fs::read(path)
    }
}

fn write_arg_or_stdout(path: &str, data: &[u8]) -> io::Result<()> {
    if path == "-" {
        io::stdout().write_all(data)
    } else {
        std::fs::write(path, data)
    }
}

#[cfg(test)]
mod tests {
    use super::{
        decrypt_bytes, encrypt_bytes, gen_hybrid_key_pair, gen_x25519_key_pair, to_public_keys,
        verify_public_keys, verify_secret_keys,
    };

    #[test]
    fn x25519_convert_and_roundtrip() {
        let sk = "AGE-SECRET-KEY-1G0M98EC4WML3SX2Z5CKRVUD0WYY7RMW83P2CU7KF6LAXPPUCGLAQCUEXRJ";
        let expected_pk = "age194a7jrglm8vy2xju34hn887qrwkkt5vm9dkj5l9vwmnr4c43gsmsldjpfj";
        assert_eq!(to_public_keys(&[sk]).unwrap(), vec![expected_pk]);
        verify_secret_keys(&[sk]).unwrap();
        verify_public_keys(&[expected_pk]).unwrap();

        let (sk2, pk2) = gen_x25519_key_pair();
        assert_eq!(to_public_keys(&[&sk2]).unwrap(), vec![pk2.clone()]);
        let cipher = encrypt_bytes(b"mahoro-test", &[&pk2]).unwrap();
        let plain = decrypt_bytes(&cipher, &[&sk2]).unwrap();
        assert_eq!(plain.as_ref(), b"mahoro-test");
    }

    #[test]
    fn pq_hybrid_convert_and_roundtrip() {
        let (sk, pk) = gen_hybrid_key_pair();
        assert!(sk.starts_with("AGE-SECRET-KEY-PQ-1"));
        assert!(pk.starts_with("age1pq1"));
        verify_secret_keys(&[&sk]).unwrap();
        assert_eq!(to_public_keys(&[&sk]).unwrap(), vec![pk.clone()]);
        let cipher = encrypt_bytes(b"mahoro-pq-test", &[&pk]).unwrap();
        let plain = decrypt_bytes(&cipher, &[&sk]).unwrap();
        assert_eq!(plain.as_ref(), b"mahoro-pq-test");
    }

    #[test]
    fn non_armored_data_passes_through_unchanged() {
        let raw = b"plain yaml: true\n";
        let out = decrypt_bytes(raw, &[""]).unwrap();
        assert_eq!(out.as_ref(), raw);
    }
}
