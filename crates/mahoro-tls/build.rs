fn main() {
    if std::env::var_os("CARGO_FEATURE_OPENSSL_ECH").is_some() {
        let version = std::env::var("DEP_OPENSSL_VERSION_NUMBER")
            .ok()
            .and_then(|version| u64::from_str_radix(&version, 16).ok());
        assert!(
            version.is_some_and(|version| version >= 0x4000_0000),
            "controller-ech requires OpenSSL 4.0 or newer"
        );
    }
}
