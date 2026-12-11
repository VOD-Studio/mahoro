//! Key material used to derive Sudoku's directional traffic keys.

use std::borrow::Cow;

use curve25519_dalek::{
    edwards::{CompressedEdwardsY, EdwardsPoint},
    scalar::Scalar,
};

/// Derives the same seed from a Sudoku public key and its corresponding split private key.
/// A 32-byte encoding that represents a point takes precedence over a master scalar.
/// Other inputs are treated as literal shared secrets after trimming whitespace.
pub fn canonical_key_seed(key: &str) -> Cow<'_, str> {
    let key = key.trim();
    if !matches!(key.len(), 64 | 128) {
        return Cow::Borrowed(key);
    }
    let Ok(bytes) = hex::decode(key) else {
        return Cow::Borrowed(key);
    };
    let point = if let Ok(encoded) = <[u8; 32]>::try_from(bytes.as_slice()) {
        CompressedEdwardsY(encoded).decompress().or_else(|| {
            let scalar = Option::<Scalar>::from(Scalar::from_canonical_bytes(encoded))?;
            Some(EdwardsPoint::mul_base(&scalar))
        })
    } else {
        split_private_public_key(&bytes)
    };
    match point {
        Some(point) => Cow::Owned(hex::encode(point.compress().to_bytes())),
        None => Cow::Borrowed(key),
    }
}

fn split_private_public_key(bytes: &[u8]) -> Option<EdwardsPoint> {
    let (left, right) = bytes.split_first_chunk::<32>()?;
    let right: [u8; 32] = right.try_into().ok()?;
    let left = Option::<Scalar>::from(Scalar::from_canonical_bytes(*left))?;
    let right = Option::<Scalar>::from(Scalar::from_canonical_bytes(right))?;
    Some(EdwardsPoint::mul_base(&(left + right)))
}

#[cfg(test)]
mod tests {
    use super::canonical_key_seed;

    #[test]
    fn key_encodings_match_pinned_client_and_server_seeds() {
        // ClientAEADSeed and ServerAEADSeed at 0455d0d28c4526937380505153e65a843d8612e8.
        let identity = format!("01{}", "00".repeat(31));
        let master = format!("02{}", "00".repeat(31));
        let ambiguous = format!("0a{}", "00".repeat(31));
        let split = format!("{identity}{master}");
        let public = format!("58{}", "66".repeat(31));
        let invalid_left = format!("{}{}", "FF".repeat(32), "00".repeat(32));
        let invalid_right = format!("{}{}", "00".repeat(32), "FF".repeat(32));
        for (input, expected) in [
            ("".to_owned(), ""),
            ("\u{3000} shared secret \u{85}".to_owned(), "shared secret"),
            ("  DEADBEEF  ".to_owned(), "DEADBEEF"),
            (format!("01{}80", "00".repeat(30)), &identity),
            (format!("EE{}7F", "FF".repeat(30)), &identity),
            (identity.clone(), &identity),
            (ambiguous.to_uppercase(), &ambiguous),
            (
                master,
                "c9a3f86aae465f0e56513864510f3997561fa2c9e85ea21dc2292309f3cd6022",
            ),
            (
                split,
                "d4b4f5784868c3020403246717ec169ff79e26608ea126a1ab69ee77d1b16712",
            ),
            (public.clone(), &public),
            (invalid_left.clone(), &invalid_left),
            (invalid_right.clone(), &invalid_right),
        ] {
            assert_eq!(canonical_key_seed(&input), expected, "input {input:?}");
        }
    }
}
