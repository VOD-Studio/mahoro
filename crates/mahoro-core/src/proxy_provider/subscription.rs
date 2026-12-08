//! Converts share links from plaintext or Base64 subscriptions into proxy definitions.

use std::borrow::Cow;
use std::collections::HashMap;

use base64::Engine;
use base64::alphabet;
use base64::engine::{DecodePaddingMode, GeneralPurpose, GeneralPurposeConfig};
use mahoro_common::structure::DynValue;
use percent_encoding::{AsciiSet, NON_ALPHANUMERIC, percent_decode_str, utf8_percent_encode};
use url::Url;

use super::Definition;

const BASE64: GeneralPurpose = GeneralPurpose::new(
    &alphabet::STANDARD,
    GeneralPurposeConfig::new()
        .with_decode_allow_trailing_bits(true)
        .with_decode_padding_mode(DecodePaddingMode::Indifferent),
);

// Characters left unescaped by Go's url.Userinfo.String.
const USER_INFO: &AsciiSet = &NON_ALPHANUMERIC
    .remove(b'-')
    .remove(b'_')
    .remove(b'.')
    .remove(b'~')
    .remove(b'$')
    .remove(b'&')
    .remove(b'+')
    .remove(b',')
    .remove(b';')
    .remove(b'=');

pub(super) fn convert(bytes: &[u8]) -> Result<Vec<Definition>, &'static str> {
    let data = decode_base64(bytes);
    let text = String::from_utf8_lossy(&data);
    let mut names = HashMap::new();
    let definitions: Vec<_> = text
        .split('\n')
        .filter_map(|line| {
            let (scheme, body) = line.trim_end_matches([' ', '\r']).split_once("://")?;
            let scheme = scheme.to_ascii_lowercase();
            match scheme.as_str() {
                "socks" | "socks5" | "socks5h" | "http" | "https" => {
                    basic_proxy(&scheme, body, &mut names)
                }
                _ => None,
            }
        })
        .collect();
    if definitions.is_empty() {
        return Err("convert v2ray subscribe error: format invalid");
    }
    Ok(definitions)
}

fn decode_base64(bytes: &[u8]) -> Cow<'_, [u8]> {
    let flattened;
    let encoded = if bytes.iter().any(|byte| matches!(byte, b'\r' | b'\n')) {
        flattened = bytes
            .iter()
            .copied()
            .filter(|byte| !matches!(byte, b'\r' | b'\n'))
            .collect::<Vec<_>>();
        &flattened
    } else {
        bytes
    };
    BASE64
        .decode(encoded)
        .map_or(Cow::Borrowed(bytes), Cow::Owned)
}

fn parse_uri(body: &str) -> Option<Url> {
    // A non-special URL scheme preserves explicit default ports and host casing.
    let mut bytes = body.as_bytes().iter();
    while let Some(byte) = bytes.next() {
        if *byte == b'%'
            && !bytes
                .next()
                .zip(bytes.next())
                .is_some_and(|(high, low)| high.is_ascii_hexdigit() && low.is_ascii_hexdigit())
        {
            return None;
        }
    }
    Url::parse(&format!("proxy://{body}")).ok()
}

fn unescape(component: &str) -> Cow<'_, str> {
    percent_decode_str(component).decode_utf8_lossy()
}

fn unique_name(names: &mut HashMap<String, usize>, name: String) -> String {
    let index = names.entry(name.clone()).or_default();
    let result = if *index == 0 {
        name
    } else {
        format!("{name}-{index:02}")
    };
    *index += 1;
    result
}

fn basic_proxy(scheme: &str, body: &str, names: &mut HashMap<String, usize>) -> Option<Definition> {
    let link = parse_uri(body)?;
    let server = link
        .host_str()?
        .trim_start_matches('[')
        .trim_end_matches(']');
    let port = link.port()?;
    let remark = link.fragment().filter(|remark| !remark.is_empty());
    let name = unique_name(
        names,
        remark.map_or_else(
            || format!("{server}:{port}"),
            |remark| unescape(remark).into_owned(),
        ),
    );
    let mut user_info = utf8_percent_encode(&unescape(link.username()), USER_INFO).to_string();
    if let Some(password) = link.password() {
        user_info.push(':');
        user_info.extend(utf8_percent_encode(&unescape(password), USER_INFO));
    }
    let credentials = decode_base64(user_info.as_bytes());
    let credentials = String::from_utf8_lossy(&credentials);
    let mut fields = credentials.split(':');
    let username = fields.next().unwrap_or_default();
    let password = fields
        .next()
        .filter(|_| fields.next().is_none())
        .unwrap_or_default();
    let kind = if scheme.starts_with("socks") {
        "socks5"
    } else {
        "http"
    };
    let mut definition = Definition::from([
        ("name".to_owned(), DynValue::String(name)),
        ("type".to_owned(), text(kind)),
        ("server".to_owned(), text(server)),
        ("port".to_owned(), DynValue::Uint(port.into())),
        ("username".to_owned(), text(username)),
        ("password".to_owned(), text(password)),
        ("skip-cert-verify".to_owned(), DynValue::Bool(true)),
    ]);
    if scheme == "https" {
        definition.insert("tls".to_owned(), DynValue::Bool(true));
    }
    Some(definition)
}

fn text(value: &str) -> DynValue {
    DynValue::String(value.to_owned())
}
