//! rust-anything adapter for the digests used by the native SSR transport.

#![forbid(unsafe_code)]

use mahoro_crypto::legacy_digest::DigestKind;

fn bytes(values: Vec<i64>) -> Vec<u8> {
    values.into_iter().map(|byte| byte as u8).collect()
}

fn numbers(values: impl IntoIterator<Item = u8>) -> Vec<i64> {
    values.into_iter().map(i64::from).collect()
}

pub fn hmac_md5(key: Vec<i64>, data: Vec<i64>) -> Result<Vec<i64>, String> {
    Ok(numbers(
        DigestKind::Md5.tag::<16>(&bytes(key), &bytes(data)),
    ))
}

pub fn hmac_sha1(key: Vec<i64>, data: Vec<i64>) -> Result<Vec<i64>, String> {
    Ok(numbers(
        DigestKind::Sha1.tag::<20>(&bytes(key), &bytes(data)),
    ))
}

pub fn md5_sum(data: Vec<i64>) -> Result<Vec<i64>, String> {
    Ok(numbers(DigestKind::Md5.sum(&bytes(data))))
}

pub fn sha1_sum(data: Vec<i64>) -> Result<Vec<i64>, String> {
    Ok(numbers(DigestKind::Sha1.sum(&bytes(data))))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bridge_preserves_bytes_and_returns_the_full_mac() {
        assert_eq!(numbers(bytes(vec![0, 1, 128, 255])), [0, 1, 128, 255]);
        assert_eq!(hmac_md5(Vec::new(), vec![255]).unwrap().len(), 16);
        assert_eq!(hmac_sha1(Vec::new(), vec![255]).unwrap().len(), 20);
    }
}
