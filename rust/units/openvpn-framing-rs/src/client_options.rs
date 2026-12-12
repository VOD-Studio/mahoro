//! Key-method 2 option and peer-info text emitted by the OpenVPN client.

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::io;

use crate::cipher_policy::{DataCipher, normalize_name};
use crate::tls_auth::Digest;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Transport {
    Tcp,
    Udp,
}

pub fn install_options(
    transport: Transport,
    cipher: impl AsRef<str>,
    auth: &str,
    comp_lzo: bool,
) -> io::Result<String> {
    let proto = match transport {
        Transport::Tcp => "TCPv4_CLIENT",
        Transport::Udp => "UDPv4",
    };
    let (mtu, compression) = if comp_lzo {
        (1544, "comp-lzo,")
    } else {
        (1550, "")
    };
    // The install profile advertises only 128 or 256 here, including with AES-192.
    let cipher = normalize_name(cipher.as_ref());
    let key_size =
        if DataCipher::from_normalized(&cipher).is_some_and(|cipher| cipher.key_length() == 32) {
            256
        } else {
            128
        };
    let auth = Digest::parse(auth).map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "unsupported OpenVPN auth digest",
        )
    })?;
    Ok(format!(
        "V4,dev-type tun,link-mtu {mtu},tun-mtu 1500,proto {proto},{compression}cipher {cipher},auth {},keysize {key_size},key-method 2,tls-client",
        auth.name(),
    ))
}

pub fn install_peer_info(
    primary: DataCipher,
    preferred: &[impl AsRef<str>],
    comp_lzo: bool,
    peer_info: &BTreeMap<String, String>,
) -> String {
    let version = peer_info
        .get("IV_VER")
        .map_or("mihomo-openvpn", String::as_str);
    let ciphers = if preferred.is_empty() {
        primary.name().to_owned()
    } else {
        preferred
            .iter()
            .map(|cipher| normalize_name(cipher.as_ref()))
            .collect::<Vec<_>>()
            .join(":")
    };
    let compression = if comp_lzo { "IV_LZO=1\n" } else { "" };
    let mut text = format!("IV_VER={version}\nIV_PROTO=22\n{compression}IV_CIPHERS={ciphers}\n");
    for (name, value) in peer_info {
        match name.as_str() {
            "IV_VER" | "IV_PROTO" | "IV_CIPHERS" => continue,
            "IV_LZO" if comp_lzo => continue,
            _ => writeln!(text, "{name}={value}").expect("writing to a String cannot fail"),
        }
    }
    text
}
