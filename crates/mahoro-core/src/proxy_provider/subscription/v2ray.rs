//! VLESS and VMess share-link options.

use std::collections::HashMap;

use super::{
    BASE64, Definition, QueryValues, go_bool, grpc_options, hostname, insert_alpn, insert_text,
    nonempty, parse_uri, proxy_definition, query_text, query_values, text, unescape, unique_name,
    websocket_options,
};
use base64::Engine;
use mahoro_common::structure::DynValue;

pub(super) fn xray(
    scheme: &str,
    body: &str,
    names: &mut HashMap<String, usize>,
) -> Option<Definition> {
    let link = parse_uri(body)?;
    let name = unique_name(
        names,
        unescape(link.fragment().unwrap_or_default()).into_owned(),
    );
    let decoded;
    let endpoint = if scheme == "vless"
        && link.port().is_none()
        && let Ok(authority) = BASE64.decode(link.host_str()?)
    {
        decoded = parse_uri(std::str::from_utf8(&authority).ok()?)?;
        &decoded
    } else {
        &link
    };
    let mut definition = proxy_definition(scheme, name, hostname(endpoint)?, endpoint.port()?);
    definition.insert("uuid".to_owned(), text(&unescape(link.username())));
    definition.insert("udp".to_owned(), DynValue::Bool(true));
    let query = query_values(&link);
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
            let mut options = websocket_options(definition, network, get("path"), get("host"));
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
