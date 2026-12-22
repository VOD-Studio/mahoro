use mahoro_openvpn::client_control::Protection;
use mahoro_openvpn::tls_auth::TlsAuth;
use mahoro_openvpn::tls_crypt::{Role, TlsCrypt};
use mahoro_openvpn::tls_crypt_v2::TlsCryptV2;

pub(super) fn protection_cases() -> [(&'static str, Protection); 4] {
    let key = std::array::from_fn(|index| index as u8);
    let mut body = key.to_vec();
    body.extend_from_slice(b"wrapped-client-key-fixture");
    let pem = pem::encode(&pem::Pem::new("OpenVPN tls-crypt-v2 client key", body));
    [
        ("plain", Protection::Plain),
        (
            "auth",
            Protection::Auth(TlsAuth::new(&key, "1", "SHA384").unwrap()),
        ),
        (
            "crypt",
            Protection::Crypt(TlsCrypt::new(&key, Role::Client)),
        ),
        (
            "crypt-v2",
            Protection::CryptV2(TlsCryptV2::from_pem(pem.as_bytes()).unwrap()),
        ),
    ]
}
