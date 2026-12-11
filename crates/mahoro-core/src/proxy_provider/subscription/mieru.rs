//! Mieru links can describe multiple ports with a distinct transport for each port.

use std::collections::HashMap;

use super::{
    Definition, insert_text, nonempty, parse_uri, text, unescape, unique_name, valid_url_escapes,
};
use mahoro_common::structure::DynValue;

fn endpoint(location: &str) -> Option<(&str, &str, &str)> {
    let (authority, path) = location.split_at(location.find('/').unwrap_or(location.len()));
    let (userinfo, address) = authority
        .rfind('@')
        .map_or(("", authority), |index| authority.split_at(index + 1));
    let host_end = if address.starts_with('[') {
        address.find(']')? + 1
    } else {
        address.rfind(':').unwrap_or(address.len())
    };
    let (host, port) = address.split_at(host_end);
    if !port.is_empty()
        && !port
            .strip_prefix(':')
            .is_some_and(|port| port.bytes().all(|byte| byte.is_ascii_digit()))
    {
        return None;
    }
    (!host.is_empty() && valid_url_escapes(host)).then_some((userinfo, host, path))
}

pub(super) fn append_links(
    body: &str,
    names: &mut HashMap<String, usize>,
    definitions: &mut Vec<Definition>,
) {
    let (location, fragment) = body.split_once('#').unwrap_or((body, ""));
    let (location, query) = location.split_once('?').unwrap_or((location, ""));
    let Some((userinfo, host, path)) = endpoint(location) else {
        return;
    };
    // The authority port is ignored. For scoped IPv6, validate the literal without its zone
    // while retaining the original spelling and zone in the definition.
    let validated_host = if host.starts_with('[')
        && let Some((ip, _)) = host.split_once("%25")
    {
        format!("{ip}]")
    } else {
        host.to_owned()
    };
    let Some(link) = parse_uri(&format!("{userinfo}{validated_host}{path}#{fragment}")) else {
        return;
    };
    let host = unescape(host.trim_start_matches('[').trim_end_matches(']'));
    let fragment = unescape(link.fragment().unwrap_or_default());
    let username = unescape(link.username());
    let password = unescape(link.password().unwrap_or_default());

    let mut query_fields = HashMap::<_, Vec<_>>::new();
    for (key, value) in query
        .split('&')
        .filter(|field| !field.contains(';') && valid_url_escapes(field))
        .flat_map(|field| url::form_urlencoded::parse(field.as_bytes()))
    {
        query_fields.entry(key).or_default().push(value);
    }
    let fields = |key| query_fields.get(key).map_or(&[][..], Vec::as_slice);
    let first = |key| fields(key).first().map_or("", |value| value.as_ref());
    let ports = fields("port");
    let protocols = fields("protocol");
    if ports.len() != protocols.len() {
        return;
    }
    let base_name = nonempty(&fragment, nonempty(first("profile"), &host));
    for (port, protocol) in ports.iter().zip(protocols) {
        let name = unique_name(names, format!("{base_name}:{port}/{protocol}"));
        let mut definition = Definition::from([
            ("name".to_owned(), DynValue::String(name)),
            ("type".to_owned(), text("mieru")),
            ("server".to_owned(), text(&host)),
            ("transport".to_owned(), text(protocol)),
            ("udp".to_owned(), DynValue::Bool(true)),
            ("username".to_owned(), text(&username)),
            ("password".to_owned(), text(&password)),
        ]);
        if port.contains('-') {
            definition.insert("port-range".to_owned(), text(port));
        } else {
            let Ok(port) = port.parse::<i64>() else {
                continue;
            };
            definition.insert("port".to_owned(), DynValue::Int(port));
        }
        for field in ["multiplexing", "handshake-mode", "traffic-pattern"] {
            insert_text(&mut definition, field, first(field));
        }
        definitions.push(definition);
    }
}

#[cfg(test)]
mod tests {
    use super::super::convert;
    use serde::Deserialize;

    #[derive(Deserialize)]
    struct Vector {
        input: String,
        proxies: Option<serde_json::Value>,
        error: Option<String>,
    }

    #[test]
    fn mieru_links_match_the_pinned_converter() {
        let vectors =
            include_str!("../../../../../rust/app-cases/fixtures/subscription-mieru-vectors.jsonl");
        for (index, line) in vectors.lines().enumerate() {
            let case: Vector = serde_json::from_str(line).unwrap();
            match convert(case.input.as_bytes()) {
                Ok(proxies) => {
                    assert_eq!(
                        serde_json::to_value(proxies).unwrap(),
                        case.proxies.unwrap(),
                        "Mieru conversion case {}",
                        index + 1
                    );
                }
                Err(error) => {
                    assert_eq!(Some(error), case.error.as_deref(), "case {}", index + 1);
                }
            }
        }
    }
}
