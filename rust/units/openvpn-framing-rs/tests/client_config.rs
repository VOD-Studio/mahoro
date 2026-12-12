use std::io::ErrorKind;

use openvpn_framing_rs::client_config::ClientConfig;
use openvpn_framing_rs::client_control::Protection;
use openvpn_framing_rs::client_options::Transport;
use serde_json::Value;

#[test]
fn prepares_inline_client_profiles_and_diagnostics_like_the_pinned_reference() {
    let ca = pem::encode(&pem::Pem::new("CERTIFICATE", [1, 2, 3]));
    let static_key = hex::encode([2; 256]);
    let mut wrapped_key = vec![3; 256];
    wrapped_key.extend_from_slice(b"wrapped-fixture");
    let crypt_v2 = pem::encode(&pem::Pem::new(
        "OpenVPN tls-crypt-v2 client key",
        wrapped_key,
    ));
    let expected: Vec<Value> = serde_json::from_str(include_str!("go-client-config.json")).unwrap();
    assert_eq!(expected.len(), 23);
    for row in expected {
        let mut config = ClientConfig {
            host: " host.test ",
            port: 443,
            ca: ca.as_bytes(),
            username: "fixture",
            ..ClientConfig::default()
        };
        let name = row["case"].as_str().unwrap();
        match name {
            "defaults" => (),
            "tcp-cbc" => {
                config.proto = " Tcp4-Client ";
                config.dev = " TUN ";
                config.cipher = " aes-cbc ";
                config.auth = "sha-1";
                config.comp_lzo = " adaptive ";
                config.ping_interval = 7;
                config.ping_restart = 31;
            }
            "ipv6-host" => {
                config.proto = "UDP4";
                config.host = " ::1 ";
                config.cipher = "CHACHA20-POLY1305";
            }
            "client-cert" => {
                config.cert = config.ca;
                config.key = config.ca;
                config.username = "";
                config.transition_window = Some(0);
            }
            "tls-auth" => {
                config.tls_auth = static_key.as_bytes();
                config.key_direction = "1";
                config.auth = "sha384";
                config.transition_window = Some(120);
            }
            "tls-crypt" => config.tls_crypt = static_key.as_bytes(),
            "tls-crypt-v2" => config.tls_crypt_v2 = crypt_v2.as_bytes(),
            "missing-port" => config.port = 0,
            "tap" => config.dev = "TAP",
            "bad-proto" => config.proto = "udp6",
            "bad-cipher" => config.cipher = "missing",
            "bad-auth" => config.auth = "missing",
            "key-direction" => config.key_direction = " 1 ",
            "legacy-conflict" => {
                config.tls_auth = static_key.as_bytes();
                config.tls_crypt = static_key.as_bytes();
            }
            "v2-conflict" => {
                config.tls_crypt = static_key.as_bytes();
                config.tls_crypt_v2 = crypt_v2.as_bytes();
            }
            "missing-ca" => config.ca = &[],
            "invalid-ca" => config.ca = b"invalid",
            "partial-identity" => config.cert = config.ca,
            "missing-credentials" => config.username = "  ",
            "negative-ping" => config.ping_interval = -1,
            "negative-restart" => config.ping_restart = -1,
            "negative-transition" => config.transition_window = Some(-1),
            "bad-static" => config.tls_auth = b"00",
            _ => panic!("unrecognized Go fixture {name}"),
        }

        let prepared = match config.prepare() {
            Ok(config) => config,
            Err(error) => {
                assert_eq!(error.kind(), ErrorKind::InvalidInput, "{name}");
                assert_eq!(
                    Some(error.to_string().as_str()),
                    row["error"].as_str(),
                    "{name}"
                );
                continue;
            }
        };
        assert!(row["error"].is_null(), "{name}");
        let transport = match prepared.transport {
            Transport::Tcp => "tcp",
            Transport::Udp => "udp",
        };
        let protection = match prepared.protection {
            Protection::Plain => "plain",
            Protection::Auth(_) => "tls-auth",
            Protection::Crypt(_) => "tls-crypt",
            Protection::CryptV2(_) => "tls-crypt-v2",
        };
        assert_eq!(row["host"], prepared.host, "{name}");
        assert_eq!(row["port"], prepared.port, "{name}");
        assert_eq!(row["proto"], transport, "{name}");
        assert_eq!(row["cipher"], prepared.cipher.name(), "{name}");
        assert_eq!(row["auth"], prepared.auth, "{name}");
        assert_eq!(row["comp-lzo"], prepared.comp_lzo, "{name}");
        assert_eq!(row["identity"], prepared.identity.is_some(), "{name}");
        assert_eq!(row["protection"], protection, "{name}");
        assert_eq!(row["ping"], prepared.ping_interval.as_secs(), "{name}");
        assert_eq!(row["restart"], prepared.ping_restart.as_secs(), "{name}");
        assert_eq!(
            row["transition"].as_u64(),
            prepared.transition_window.map(|window| window.as_secs()),
            "{name}",
        );
    }
}
