//! Differential adapters for the native Shadowsocks registry and KDF.

#![forbid(unsafe_code)]

use mahoro_crypto::shadowsocks::{evp_bytes_to_key_md5, list_cipher as native_list};

pub fn list_cipher() -> Result<Vec<String>, String> {
    Ok(native_list().map(str::to_owned).collect())
}

pub fn kdf(password: String, key_len: i64) -> Result<Option<Vec<i64>>, String> {
    let key_len = usize::try_from(key_len).map_err(|error| error.to_string())?;
    Ok((key_len != 0).then(|| {
        evp_bytes_to_key_md5(password.as_bytes(), key_len)
            .into_iter()
            .map(i64::from)
            .collect()
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn registry_is_sorted_and_kdf_preserves_requested_length() {
        let list = list_cipher().unwrap();
        assert_eq!(list.len(), 20);
        assert!(list.windows(2).all(|names| names[0] < names[1]));
        assert_eq!(kdf(String::new(), 0).unwrap(), None);
        assert_eq!(kdf("secret".to_owned(), 33).unwrap().unwrap().len(), 33);
    }
}
