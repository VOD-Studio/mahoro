//! Configuration diagnostics for age identity files. Leave identity
//! construction to age and identify the failing line for both CLI users.

use bech32::primitives::decode::{CheckedHrpstring, PaddingError};
use mahoro_common::diagnostic::quote;

use super::AgeError;

const CLASSIC: &str = "AGE-SECRET-KEY-";
const HYBRID: &str = "AGE-SECRET-KEY-PQ-";

pub(super) fn verify(input: &str) -> Result<(), AgeError> {
    let mut found = false;
    // Match the input and token limits of the reference identity scanner.
    let bytes = &input.as_bytes()[..input.len().min(1 << 24)];
    for (index, line) in bytes.split(|b| *b == b'\n').enumerate() {
        if line.len() >= 1 << 16 {
            return Err(AgeError::InvalidKey(
                "failed to read identities file: bufio.Scanner: token too long".into(),
            ));
        }
        let line = line.strip_suffix(b"\r").unwrap_or(line);
        if line.is_empty() || line.starts_with(b"#") {
            continue;
        }
        let line = std::str::from_utf8(line)
            .map_err(|_| AgeError::InvalidKey("identities file is not valid UTF-8".into()))?;
        let prefix = if line.starts_with("AGE-SECRET-KEY-1") {
            CLASSIC
        } else if line.starts_with("AGE-SECRET-KEY-PQ-1") {
            HYBRID
        } else {
            return Err(AgeError::InvalidKey(format!(
                "error at line {}: unknown identity type: {}",
                index + 1,
                quote(line)
            )));
        };
        validate(line, prefix).map_err(|detail| {
            AgeError::InvalidKey(format!(
                "error at line {}: malformed secret key: {detail}",
                index + 1
            ))
        })?;
        found = true;
    }
    if found {
        Ok(())
    } else {
        Err(AgeError::InvalidKey("no identities found".into()))
    }
}

fn validate(line: &str, prefix: &str) -> Result<(), String> {
    if line.chars().any(char::is_lowercase) {
        return Err("mixed case".into());
    }
    let pos = line
        .rfind('1')
        .expect("identity prefix includes a separator");
    let len = line.len();
    if pos + 7 > len {
        return Err(format!(
            "separator '1' at invalid position: pos={pos}, len={len}"
        ));
    }
    if let Some((i, ch)) = line[..pos]
        .char_indices()
        .find(|(_, ch)| !ch.is_ascii_graphic())
    {
        return Err(format!(
            "invalid character human-readable part: s[{i}]={}",
            ch as u32
        ));
    }
    for (i, ch) in line[pos + 1..].char_indices() {
        let lower = ch.to_ascii_lowercase();
        if bech32::Fe32::from_char(lower).is_err() {
            return Err(format!(
                "invalid character data part: s[{i}]={}",
                lower as u32
            ));
        }
    }
    let encoded = CheckedHrpstring::new::<bech32::Bech32>(line).map_err(|_| "invalid checksum")?;
    // Age uses the same 5-to-8 bit regrouping without padding.
    encoded
        .validate_segwit_padding()
        .map_err(|reason| match reason {
            PaddingError::TooMuch => "illegal zero padding",
            PaddingError::NonZero => "non-zero padding",
            _ => "invalid padding",
        })?;
    if &line[..pos] != prefix {
        return Err(format!("unknown type {}", quote(&line[..pos])));
    }
    if prefix == CLASSIC {
        line.parse::<age::x25519::Identity>()
            .map(|_| ())
            .map_err(|_| "invalid X25519 secret key".to_owned())
    } else {
        line.parse::<age::pq::Identity>()
            .map(|_| ())
            .map_err(|_| "invalid MLKEM768-X25519 secret key".to_owned())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn malformed_config_reports_the_first_non_comment_line() {
        for (input, detail) in [
            ("not-a-key", "unknown identity type: \"not-a-key\""),
            ("AGE-SECRET-KEY-1QqQQQQ", "malformed secret key: mixed case"),
            (
                "AGE-SECRET-KEY-1INVALID",
                "malformed secret key: invalid character data part: s[0]=105",
            ),
            (
                "AGE-SECRET-KEY-1QQQQQQ",
                "malformed secret key: invalid checksum",
            ),
            (
                "AGE-SECRET-KEY-PQ-1BAD",
                "malformed secret key: separator '1' at invalid position: pos=18, len=22",
            ),
        ] {
            let error = verify(&format!("# test\r\n\r\n{input}\r\n")).unwrap_err();
            assert_eq!(error.to_string(), format!("error at line 3: {detail}"));
        }
        assert_eq!(
            verify("# test\n").unwrap_err().to_string(),
            "no identities found"
        );
    }
}
