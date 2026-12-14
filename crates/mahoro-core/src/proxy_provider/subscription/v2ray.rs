//! VLESS and VMess share-link options.

mod xhttp;

use std::collections::HashMap;

use super::{
    Definition, Endpoint, QueryValues, USER_INFO, go_bool, grpc_options, insert_alpn, insert_text,
    nonempty, proxy_definition, query_pairs, query_text, query_values, text, try_decode_base64,
    unescape, unique_name, valid_url_escapes, websocket_options,
};
use mahoro_common::structure::DynValue;
use mahoro_transport::ws::random_user_agent;
use percent_encoding::{AsciiSet, percent_decode_str, percent_encode};
use serde::Deserialize;
use url::form_urlencoded;

pub(super) fn vmess(body: &str, names: &mut HashMap<String, usize>) -> Option<Definition> {
    match try_decode_base64(body.as_bytes()) {
        Ok(data) => v2rayn(&data, names),
        Err(_) => xray("vmess", body, names),
    }
}

fn v2rayn(data: &[u8], names: &mut HashMap<String, usize>) -> Option<Definition> {
    let values = Definition::deserialize(&mut serde_json::Deserializer::from_slice(data)).ok()?;
    let DynValue::String(remark) = values.get("ps")? else {
        return None;
    };
    let name = unique_name(names, remark.clone());
    let mut definition = Definition::from([
        ("name".to_owned(), DynValue::String(name)),
        ("type".to_owned(), text("vmess")),
        ("udp".to_owned(), DynValue::Bool(true)),
        ("xudp".to_owned(), DynValue::Bool(true)),
        ("tls".to_owned(), DynValue::Bool(false)),
        ("skip-cert-verify".to_owned(), DynValue::Bool(false)),
    ]);
    for (key, field) in [("server", "add"), ("port", "port"), ("uuid", "id")] {
        definition.insert(
            key.to_owned(),
            values.get(field).cloned().unwrap_or(DynValue::Null),
        );
    }
    definition.insert(
        "alterId".to_owned(),
        values.get("aid").cloned().unwrap_or(DynValue::Uint(0)),
    );
    let get = |key| match values.get(key) {
        Some(DynValue::String(value)) => value.as_str(),
        _ => "",
    };
    definition.insert("cipher".to_owned(), text(nonempty(get("scy"), "auto")));
    insert_text(&mut definition, "servername", get("sni"));
    if let Some(DynValue::String(security)) = values.get("tls") {
        definition.insert(
            "tls".to_owned(),
            DynValue::Bool(security.to_ascii_lowercase().ends_with("tls")),
        );
        if let Some(DynValue::String(alpn)) = values.get("alpn") {
            definition.insert(
                "alpn".to_owned(),
                DynValue::Seq(alpn.split(',').map(text).collect()),
            );
        }
    }
    let Some(DynValue::String(network)) = values.get("net") else {
        return Some(definition);
    };
    let network = network.to_ascii_lowercase();
    let network = if get("type") == "http" {
        "http"
    } else if network == "http" {
        "h2"
    } else {
        &network
    };
    definition.insert("network".to_owned(), text(network));
    let path = get("path");
    let host = get("host");
    match network {
        "http" => {
            definition.insert("http-opts".to_owned(), http_options(path, host, ""));
        }
        "h2" => {
            definition.insert("h2-opts".to_owned(), h2_options(path, host));
        }
        "ws" | "httpupgrade" => {
            let path = nonempty(path, "/");
            let mut options = websocket_options(&mut definition, network, path, host, "");
            apply_vmess_early_data(&mut options, network, path);
            definition.insert("ws-opts".to_owned(), DynValue::Map(options));
        }
        "grpc" => {
            let service = values.get("path").cloned().unwrap_or(DynValue::Null);
            definition.insert(
                "grpc-opts".to_owned(),
                DynValue::Map(Definition::from([(
                    "grpc-service-name".to_owned(),
                    service,
                )])),
            );
        }
        _ => {}
    }
    Some(definition)
}

fn apply_vmess_early_data(options: &mut Definition, network: &str, path: &str) {
    let (without_fragment, fragment) = path.split_once('#').unwrap_or((path, ""));
    let Some((path, raw_query)) = without_fragment.split_once('?') else {
        return;
    };
    if !valid_url_escapes(path)
        || !valid_url_escapes(fragment)
        || without_fragment.bytes().any(|b| b.is_ascii_control())
    {
        return;
    }
    let mut query: Vec<_> = query_pairs(raw_query).collect();
    let first = |key| {
        query
            .iter()
            .find(|(name, _)| name == key)
            .map(|(_, value)| value.as_ref())
    };
    let early_data = first("ed").and_then(|value| value.parse().ok());
    let header = first("eh").map(str::to_owned);
    if let Some(size) = early_data {
        set_early_data(options, network, size);
        query.retain(|(name, _)| name != "ed");
        query.sort_by(|(a, _), (b, _)| a.cmp(b));
        let mut normalized = escaped_component(path, false);
        if !query.is_empty() {
            normalized.push('?');
            let encoded = form_urlencoded::Serializer::new(String::new())
                .extend_pairs(query)
                .finish();
            // Go's QueryEscape keeps tilde and escapes asterisks.
            normalized.push_str(&encoded.replace('*', "%2A").replace("%7E", "~"));
        }
        if !fragment.is_empty() {
            normalized.push('#');
            normalized.push_str(&escaped_component(fragment, true));
        }
        options.insert("path".to_owned(), DynValue::String(normalized));
    }
    if let Some(header) = header {
        insert_text(options, "early-data-header-name", &header);
    }
}

// net/url keeps valid raw escapes, including their original hex case. When any
// character needs escaping it instead renders the entire decoded component.
fn escaped_component(value: &str, fragment: bool) -> String {
    const PATH: &AsciiSet = &USER_INFO.remove(b'/').remove(b':').remove(b'@');
    const FRAGMENT: &AsciiSet = &PATH
        .remove(b'!')
        .remove(b'(')
        .remove(b')')
        .remove(b'*')
        .remove(b'?');
    if value.bytes().all(|b| {
        b.is_ascii_alphanumeric() || b"-._~!$&'()*+,;=:@[]%/".contains(&b) || fragment && b == b'?'
    }) {
        return value.to_owned();
    }
    let decoded: Vec<_> = percent_decode_str(value).collect();
    percent_encode(&decoded, if fragment { FRAGMENT } else { PATH }).to_string()
}

pub(super) fn xray(
    scheme: &str,
    body: &str,
    names: &mut HashMap<String, usize>,
) -> Option<Definition> {
    let original = Endpoint::parse(body)?;
    let name = unique_name(
        names,
        unescape(original.link.fragment().unwrap_or_default()).into_owned(),
    );
    let decoded;
    let endpoint;
    let address = if scheme == "vless"
        && original.port.is_empty()
        && let Ok(authority) = try_decode_base64(original.server.as_bytes())
    {
        decoded = authority;
        endpoint = Endpoint::parse(std::str::from_utf8(&decoded).ok()?)?;
        &endpoint
    } else {
        &original
    };
    if address.server.is_empty() || address.port.is_empty() {
        return None;
    }
    let mut definition = proxy_definition(scheme, name, &address.server, address.port);
    definition.insert("uuid".to_owned(), text(&unescape(original.username)));
    definition.insert("udp".to_owned(), DynValue::Bool(true));
    let query = query_values(&original.link);
    let get = |key| query_text(&query, key);
    let security = get("security").to_ascii_lowercase();
    if security.ends_with("tls") || security == "reality" {
        definition.insert("tls".to_owned(), DynValue::Bool(true));
        definition.insert(
            "client-fingerprint".to_owned(),
            text(nonempty(get("fp"), "chrome")),
        );
        insert_alpn(&mut definition, get("alpn"));
        insert_text(&mut definition, "fingerprint", get("pcs"));
    }
    insert_text(&mut definition, "servername", get("sni"));
    if !get("pbk").is_empty() {
        let mut options = Definition::from([
            ("public-key".to_owned(), text(get("pbk"))),
            ("short-id".to_owned(), text(get("sid"))),
        ]);
        if let Some(enabled) = go_bool(get("support-x25519mlkem768")) {
            options.insert("support-x25519mlkem768".to_owned(), DynValue::Bool(enabled));
        }
        definition.insert("reality-opts".to_owned(), DynValue::Map(options));
    }
    match get("packetEncoding") {
        "none" => {}
        "packet" => {
            definition.insert("packet-addr".to_owned(), DynValue::Bool(true));
        }
        _ => {
            definition.insert("xudp".to_owned(), DynValue::Bool(true));
        }
    }
    if scheme == "vless" {
        insert_text(&mut definition, "flow", &get("flow").to_ascii_lowercase());
        insert_text(&mut definition, "encryption", get("encryption"));
    } else {
        definition.insert("alterId".to_owned(), DynValue::Uint(0));
        definition.insert(
            "cipher".to_owned(),
            text(nonempty(get("encryption"), "auto")),
        );
    }
    apply_network(&query, &mut definition)?;
    Some(definition)
}

fn apply_network(query: &QueryValues<'_>, definition: &mut Definition) -> Option<()> {
    let get = |key| query_text(query, key);
    let requested = nonempty(get("type"), "tcp").to_ascii_lowercase();
    let network = match requested.as_str() {
        "tcp" if get("headerType").eq_ignore_ascii_case("http") => "http",
        "http" => "h2",
        network => network,
    };
    definition.insert("network".to_owned(), text(network));
    match network {
        "http" => {
            definition.insert(
                "http-opts".to_owned(),
                http_options(get("path"), get("host"), get("method")),
            );
        }
        "h2" => {
            definition.insert("h2-opts".to_owned(), h2_options(get("path"), get("host")));
        }
        "ws" | "httpupgrade" => {
            let mut options = websocket_options(
                definition,
                network,
                get("path"),
                get("host"),
                random_user_agent(),
            );
            if !get("ed").is_empty() {
                set_early_data(&mut options, network, get("ed").parse().ok()?);
            }
            insert_text(&mut options, "early-data-header-name", get("eh"));
            definition.insert("ws-opts".to_owned(), DynValue::Map(options));
        }
        "grpc" => {
            definition.insert("grpc-opts".to_owned(), grpc_options(get("serviceName")));
        }
        "xhttp" => {
            let mut options = Definition::new();
            for key in ["path", "host", "mode"] {
                insert_text(&mut options, key, get(key));
            }
            xhttp::apply_extra(get("extra"), &mut options);
            definition.insert("xhttp-opts".to_owned(), DynValue::Map(options));
        }
        _ => {}
    }
    Some(())
}

fn http_options(path: &str, host: &str, method: &str) -> DynValue {
    let mut headers = Definition::new();
    if !host.is_empty() {
        headers.insert("Host".to_owned(), DynValue::Seq(vec![text(host)]));
    }
    let mut options = Definition::from([
        (
            "path".to_owned(),
            DynValue::Seq(vec![text(nonempty(path, "/"))]),
        ),
        ("headers".to_owned(), DynValue::Map(headers)),
    ]);
    insert_text(&mut options, "method", method);
    DynValue::Map(options)
}

fn h2_options(path: &str, host: &str) -> DynValue {
    let mut options = Definition::from([("path".to_owned(), text(nonempty(path, "/")))]);
    if !host.is_empty() {
        options.insert("host".to_owned(), DynValue::Seq(vec![text(host)]));
    }
    DynValue::Map(options)
}

fn set_early_data(options: &mut Definition, network: &str, size: i64) {
    if network == "httpupgrade" {
        options.insert(
            "v2ray-http-upgrade-fast-open".to_owned(),
            DynValue::Bool(true),
        );
    } else {
        options.insert("max-early-data".to_owned(), DynValue::Int(size));
        options.insert(
            "early-data-header-name".to_owned(),
            text("Sec-WebSocket-Protocol"),
        );
    }
}
