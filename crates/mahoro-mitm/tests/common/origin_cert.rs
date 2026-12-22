pub(super) fn generate_cert(san: &str) -> (String, String) {
    let certified = rcgen::generate_simple_self_signed(vec![san.to_owned()]).unwrap();
    (certified.cert.pem(), certified.signing_key.serialize_pem())
}
