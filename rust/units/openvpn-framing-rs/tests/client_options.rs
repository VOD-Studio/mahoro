use std::collections::BTreeMap;

use openvpn_framing_rs::cipher_policy::DataCipher;
use openvpn_framing_rs::client_options::{Transport, install_options, install_peer_info};
use serde_json::Value;

#[test]
fn install_profile_options_and_peer_info_match_pinned_go() {
    let fixtures: Vec<Value> =
        serde_json::from_str(include_str!("go-client-options.json")).unwrap();
    assert_eq!(fixtures.len(), 7);
    for fixture in fixtures {
        let transport = match fixture["proto"].as_str().unwrap() {
            "tcp" => Transport::Tcp,
            "udp" => Transport::Udp,
            proto => panic!("unexpected protocol: {proto}"),
        };
        let cipher = DataCipher::parse(fixture["cipher"].as_str().unwrap()).unwrap();
        let auth = match fixture["auth"].as_str().unwrap() {
            "SHA256" => "",
            "SHA1" => "sha-1",
            name => name,
        };
        let comp_lzo = fixture["comp_lzo"] == "yes";
        let preferred: Vec<_> = fixture["data_ciphers"]
            .as_array()
            .into_iter()
            .flatten()
            .map(|cipher| DataCipher::parse(cipher.as_str().unwrap()).unwrap())
            .collect();
        let peer_info: BTreeMap<_, _> = fixture["peer_info"]
            .as_object()
            .into_iter()
            .flatten()
            .map(|(name, value)| (name.clone(), value.as_str().unwrap().to_owned()))
            .collect();
        assert_eq!(
            install_options(transport, cipher, auth, comp_lzo).unwrap(),
            fixture["options"].as_str().unwrap()
        );
        assert_eq!(
            install_peer_info(cipher, &preferred, comp_lzo, &peer_info),
            fixture["metadata"].as_str().unwrap()
        );
    }
}
