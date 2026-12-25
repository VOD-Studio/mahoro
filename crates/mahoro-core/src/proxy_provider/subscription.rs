//! Converts share links from plaintext or Base64 subscriptions into proxy definitions.

mod endpoint;
mod mieru;
mod ss_userinfo;
mod v2ray;

use std::borrow::Cow;
use std::collections::HashMap;

use base64::Engine;
use base64::alphabet;
use base64::engine::{DecodePaddingMode, GeneralPurpose, GeneralPurposeConfig};
use endpoint::Endpoint;
use mahoro_common::structure::DynValue;
use mahoro_transport::ws::random_user_agent;
use percent_encoding::{AsciiSet, NON_ALPHANUMERIC, percent_decode_str};
use url::Url;

use super::Definition;

const STANDARD_PADDED: GeneralPurpose =
    base64_engine(&alphabet::STANDARD, DecodePaddingMode::RequireCanonical);
const STANDARD_RAW: GeneralPurpose =
    base64_engine(&alphabet::STANDARD, DecodePaddingMode::RequireNone);
const URL_PADDED: GeneralPurpose =
    base64_engine(&alphabet::URL_SAFE, DecodePaddingMode::RequireCanonical);
const URL_RAW: GeneralPurpose = base64_engine(&alphabet::URL_SAFE, DecodePaddingMode::RequireNone);

const fn base64_engine(
    alphabet: &alphabet::Alphabet,
    padding: DecodePaddingMode,
) -> GeneralPurpose {
    GeneralPurpose::new(
        alphabet,
        GeneralPurposeConfig::new()
            .with_decode_allow_trailing_bits(true)
            .with_decode_padding_mode(padding),
    )
}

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
    let mut definitions = Vec::new();
    for line in text.split('\n') {
        let Some((scheme, body)) = line.trim_end_matches([' ', '\r']).split_once("://") else {
            continue;
        };
        let scheme = scheme.to_ascii_lowercase();
        let definition = match scheme.as_str() {
            "socks" | "socks5" | "socks5h" | "http" | "https" => {
                basic_proxy(&scheme, body, &mut names)
            }
            "ss" => shadowsocks(body, &mut names),
            "ssr" => shadowsocksr(body, &mut names),
            "trojan" => trojan(body, &mut names),
            "anytls" => anytls(body, &mut names),
            "hysteria" => hysteria(body, &mut names),
            "hysteria2" | "hy2" | "hysteria2+realm" | "hy2+realm" => {
                hysteria2(body, scheme.ends_with("+realm"), &mut names)
            }
            "tuic" => tuic(body, &mut names),
            "vless" => v2ray::xray(&scheme, body, &mut names),
            "vmess" => v2ray::vmess(body, &mut names),
            "mierus" => {
                mieru::append_links(body, &mut names, &mut definitions);
                None
            }
            _ => None,
        };
        definitions.extend(definition);
    }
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
    try_decode_base64(encoded).map_or(Cow::Borrowed(bytes), Cow::Owned)
}

// Go tries RawStdEncoding and StdEncoding. A partially padded value fails both.
fn try_decode_base64(encoded: &[u8]) -> Result<Vec<u8>, base64::DecodeError> {
    if encoded.ends_with(b"=") {
        STANDARD_PADDED.decode(encoded)
    } else {
        STANDARD_RAW.decode(encoded)
    }
}

// Go's convert.TryDecodeBase64 selects padded vs raw by length % 4 and tries standard then URL-safe.
fn try_decode_base64_any(encoded: &[u8]) -> Result<Vec<u8>, base64::DecodeError> {
    if encoded.len().is_multiple_of(4) {
        STANDARD_PADDED
            .decode(encoded)
            .or_else(|_| URL_PADDED.decode(encoded))
    } else {
        STANDARD_RAW
            .decode(encoded)
            .or_else(|_| URL_RAW.decode(encoded))
    }
}

fn valid_url_escapes(body: &str) -> bool {
    let mut bytes = body.as_bytes().iter();
    while let Some(byte) = bytes.next() {
        if *byte == b'%'
            && !bytes
                .next()
                .zip(bytes.next())
                .is_some_and(|(high, low)| high.is_ascii_hexdigit() && low.is_ascii_hexdigit())
        {
            return false;
        }
    }
    true
}

fn parse_uri(body: &str) -> Option<Url> {
    let (address, fragment) = body.split_once('#').unwrap_or((body, ""));
    let endpoint = address
        .split_once('?')
        .map_or(address, |(endpoint, _)| endpoint);
    if !valid_url_escapes(endpoint) || !valid_url_escapes(fragment) {
        return None;
    }
    // A non-special URL scheme preserves explicit default ports and host casing.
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
    let endpoint = Endpoint::parse(body)?;
    let (server, port) = (&*endpoint.server, endpoint.port);
    if server.is_empty() || port.is_empty() {
        return None;
    }
    let remark = endpoint.link.fragment().filter(|remark| !remark.is_empty());
    let name = unique_name(
        names,
        remark.map_or_else(
            || format!("{server}:{port}"),
            |remark| unescape(remark).into_owned(),
        ),
    );
    let user_info = endpoint.encoded_userinfo();
    let credentials = decode_base64(user_info.as_bytes());
    let mut fields = credentials.split(|&b| b == b':');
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
        ("port".to_owned(), text(port)),
        (
            "username".to_owned(),
            subscription_string(username.to_vec()),
        ),
        (
            "password".to_owned(),
            subscription_string(password.to_vec()),
        ),
        ("skip-cert-verify".to_owned(), DynValue::Bool(true)),
    ]);
    if scheme == "https" {
        definition.insert("tls".to_owned(), DynValue::Bool(true));
    }
    Some(definition)
}

fn shadowsocks(body: &str, names: &mut HashMap<String, usize>) -> Option<Definition> {
    let endpoint = Endpoint::parse(body)?;
    let name = unique_name(
        names,
        unescape(endpoint.link.fragment().unwrap_or_default()).into_owned(),
    );
    let legacy;
    let endpoint = if endpoint.port.is_empty() {
        legacy = try_decode_base64_any(endpoint.server.as_bytes()).ok()?;
        Endpoint::parse(std::str::from_utf8(&legacy).ok()?)?
    } else {
        endpoint
    };
    let username: Vec<_> = percent_decode_str(endpoint.username).collect();
    let (cipher, password) = if let Some(secret) = endpoint.password {
        (username, percent_decode_str(secret).collect())
    } else {
        ss_userinfo::decode(&username)?
    };
    let mut definition = proxy_definition("ss", name, &endpoint.server, endpoint.port);
    definition.extend([
        ("cipher".to_owned(), subscription_string(cipher)),
        ("password".to_owned(), subscription_string(password)),
        ("udp".to_owned(), DynValue::Bool(true)),
    ]);
    let query = query_values(&endpoint.link);
    if query_text(&query, "udp-over-tcp") == "true" || query_text(&query, "uot") == "1" {
        definition.insert("udp-over-tcp".to_owned(), DynValue::Bool(true));
    }
    if let Some((plugin, options)) = query_text(&query, "plugin").split_once(';') {
        let options = options.replace(';', "&");
        let parameters = first_values(url::form_urlencoded::parse(options.as_bytes()));
        let option = |key| query_text(&parameters, key);
        let (kind, fields) = if plugin.contains("obfs") {
            (
                "obfs",
                Definition::from([
                    ("mode".to_owned(), text(option("obfs"))),
                    ("host".to_owned(), text(option("obfs-host"))),
                ]),
            )
        } else if plugin.contains("v2ray-plugin") {
            (
                "v2ray-plugin",
                Definition::from([
                    (
                        "mode".to_owned(),
                        text(nonempty(option("mode"), option("obfs"))),
                    ),
                    (
                        "host".to_owned(),
                        text(nonempty(option("host"), option("obfs-host"))),
                    ),
                    ("path".to_owned(), text(option("path"))),
                    ("tls".to_owned(), DynValue::Bool(options.contains("tls"))),
                ]),
            )
        } else {
            return Some(definition);
        };
        definition.insert("plugin".to_owned(), text(kind));
        definition.insert("plugin-opts".to_owned(), DynValue::Map(fields));
    }
    Some(definition)
}

fn shadowsocksr(body: &str, names: &mut HashMap<String, usize>) -> Option<Definition> {
    // The outer encoding chooses its padding mode by the original input length.
    let engine = match (body.contains(['-', '_']), body.len().is_multiple_of(4)) {
        (true, true) => &URL_PADDED,
        (true, false) => &URL_RAW,
        (false, true) => &STANDARD_PADDED,
        (false, false) => &STANDARD_RAW,
    };
    let decoded = decode_ssr_field(body, engine)?;
    let decoded = String::from_utf8_lossy(&decoded);
    let (fields, query) = decoded.split_once("/?")?;
    let [host, port, protocol, method, obfs, password] =
        fields.splitn(7, ':').collect::<Vec<_>>().try_into().ok()?;
    if query.contains(';') || !valid_url_escapes(query) {
        return None;
    }
    let query = query.replace('+', "-").replace('/', "_");
    let params = first_values(url::form_urlencoded::parse(query.as_bytes()));
    let decode_raw = |value: &str| decode_ssr_field(value, &URL_RAW).unwrap_or_default();
    let remark = decode_raw(query_text(&params, "remarks"));
    let password = decode_raw(&password.replace('+', "-").replace('/', "_"));
    let mut definition = Definition::from([
        (
            "name".to_owned(),
            DynValue::String(unique_name(
                names,
                String::from_utf8_lossy(&remark).into_owned(),
            )),
        ),
        ("type".to_owned(), text("ssr")),
        ("server".to_owned(), text(host)),
        ("port".to_owned(), text(port)),
        ("cipher".to_owned(), text(method)),
        ("password".to_owned(), subscription_string(password)),
        ("obfs".to_owned(), text(obfs)),
        ("protocol".to_owned(), text(protocol)),
        ("udp".to_owned(), DynValue::Bool(true)),
    ]);
    for (parameter, property) in [
        ("obfsparam", "obfs-param"),
        ("protoparam", "protocol-param"),
    ] {
        let value = decode_raw(query_text(&params, parameter));
        if !value.is_empty() {
            definition.insert(property.to_owned(), subscription_string(value));
        }
    }
    Some(definition)
}

fn decode_ssr_field(data: &str, engine: &GeneralPurpose) -> Option<Vec<u8>> {
    if data.contains(['\r', '\n']) {
        engine.decode(data.replace(['\r', '\n'], "")).ok()
    } else {
        engine.decode(data).ok()
    }
}

fn subscription_string(data: Vec<u8>) -> DynValue {
    match String::from_utf8(data) {
        Ok(text) => DynValue::String(text),
        Err(error) => DynValue::ByteString(error.into_bytes()),
    }
}

fn trojan(body: &str, names: &mut HashMap<String, usize>) -> Option<Definition> {
    let endpoint = Endpoint::parse(body)?;
    let name = unique_name(
        names,
        unescape(endpoint.link.fragment().unwrap_or_default()).into_owned(),
    );
    let mut definition = proxy_definition("trojan", name, &endpoint.server, endpoint.port);
    let query = query_values(&endpoint.link);
    let get = |key| query_text(&query, key);
    definition.extend([
        (
            "password".to_owned(),
            subscription_string(percent_decode_str(endpoint.username).collect()),
        ),
        ("udp".to_owned(), DynValue::Bool(true)),
        (
            "skip-cert-verify".to_owned(),
            DynValue::Bool(go_bool(get("allowInsecure")).unwrap_or(false)),
        ),
        (
            "client-fingerprint".to_owned(),
            text(nonempty(get("fp"), "chrome")),
        ),
    ]);
    insert_text(&mut definition, "sni", get("sni"));
    insert_text(&mut definition, "fingerprint", get("pcs"));
    insert_alpn(&mut definition, get("alpn"));

    let network = get("type").to_ascii_lowercase();
    insert_text(&mut definition, "network", &network);
    match network.as_str() {
        "ws" | "httpupgrade" => {
            let options = websocket_options(
                &mut definition,
                &network,
                get("path"),
                get("host"),
                random_user_agent(),
            );
            definition.insert("ws-opts".to_owned(), DynValue::Map(options));
        }
        "grpc" => {
            definition.insert("grpc-opts".to_owned(), grpc_options(get("serviceName")));
        }
        _ => {}
    }
    Some(definition)
}

fn anytls(body: &str, names: &mut HashMap<String, usize>) -> Option<Definition> {
    let endpoint = Endpoint::parse(body)?;
    let (server, port) = (&*endpoint.server, endpoint.port);
    if server.is_empty() || port.is_empty() {
        return None;
    }
    let username = subscription_string(percent_decode_str(endpoint.username).collect());
    let password = endpoint.password.map_or_else(
        || username.clone(),
        |secret| subscription_string(percent_decode_str(secret).collect()),
    );
    let link = &endpoint.link;
    let fragment = unescape(link.fragment().unwrap_or_default());
    let name = if fragment.is_empty() {
        format!("{server}:{port}")
    } else {
        fragment.into_owned()
    };
    let query = query_values(link);
    Some(Definition::from([
        (
            "name".to_owned(),
            DynValue::String(unique_name(names, name)),
        ),
        ("type".to_owned(), text("anytls")),
        ("server".to_owned(), text(server)),
        ("port".to_owned(), text(port)),
        ("username".to_owned(), username),
        ("password".to_owned(), password),
        ("sni".to_owned(), text(query_text(&query, "sni"))),
        ("fingerprint".to_owned(), text(query_text(&query, "hpkp"))),
        (
            "skip-cert-verify".to_owned(),
            DynValue::Bool(query_text(&query, "insecure") == "1"),
        ),
        ("udp".to_owned(), DynValue::Bool(true)),
    ]))
}

fn hysteria(body: &str, names: &mut HashMap<String, usize>) -> Option<Definition> {
    let (without_fragment, fragment) = body.split_once('#').unwrap_or((body, ""));
    let (location, query) = without_fragment
        .split_once('?')
        .unwrap_or((without_fragment, ""));
    let (authority, path) = location.split_at(location.find('/').unwrap_or(location.len()));
    let (host, port) = if !authority.ends_with(']')
        && let Some((host, port)) = authority.rsplit_once(':')
        && !port.contains('@')
    {
        if !port.bytes().all(|byte| byte.is_ascii_digit()) {
            return None;
        }
        (host, port)
    } else {
        (authority, "")
    };
    // Keep the original port text for Go's weak integer decoder. URL parsing does
    // not reject malformed escapes in the query, which Go skips field by field.
    let link = parse_uri(&format!("{host}{path}#{fragment}"))?;
    let authority_host = host
        .rsplit('@')
        .next()?
        .trim_start_matches('[')
        .trim_end_matches(']');
    hostname(&link)?;
    let server = unescape(authority_host);
    let name = unique_name(
        names,
        unescape(link.fragment().unwrap_or_default()).into_owned(),
    );

    let mut values = HashMap::new();
    for field in query.split('&') {
        if field.contains(';') || !valid_url_escapes(field) {
            continue;
        }
        let (key, value) = field.split_once('=').unwrap_or((field, ""));
        let key = unescape(&key.replace('+', " ")).into_owned();
        values
            .entry(key)
            .or_insert_with(|| percent_decode_str(&value.replace('+', " ")).collect::<Vec<u8>>());
    }
    let bytes = |key| values.get(key).map_or(&[][..], Vec::as_slice);
    let get = |key| String::from_utf8_lossy(bytes(key));
    let up = get("up");
    let up_alias = get("upmbps");
    let down = get("down");
    let down_alias = get("downmbps");
    let mut definition = Definition::from([
        ("name".to_owned(), DynValue::String(name)),
        ("type".to_owned(), text("hysteria")),
        ("server".to_owned(), text(&server)),
        ("port".to_owned(), text(port)),
        ("sni".to_owned(), text(&get("peer"))),
        ("protocol".to_owned(), text(&get("protocol"))),
        (
            "auth_str".to_owned(),
            subscription_string(bytes("auth").to_vec()),
        ),
        (
            "obfs".to_owned(),
            subscription_string(bytes("obfs").to_vec()),
        ),
        ("up".to_owned(), text(nonempty(&up, &up_alias))),
        ("down".to_owned(), text(nonempty(&down, &down_alias))),
        (
            "skip-cert-verify".to_owned(),
            DynValue::Bool(go_bool(&get("insecure")).unwrap_or(false)),
        ),
    ]);
    insert_alpn(&mut definition, &get("alpn"));
    Some(definition)
}

fn hysteria2(body: &str, realm: bool, names: &mut HashMap<String, usize>) -> Option<Definition> {
    let (location, fragment) = body.split_once('#').unwrap_or((body, ""));
    let (location, query) = location.split_once('?').unwrap_or((location, ""));
    let (authority, path) = location.split_at(location.find('/').unwrap_or(location.len()));
    let (userinfo, host) = authority.rsplit_once('@').unwrap_or(("", authority));
    let (host, ports) = if host.ends_with(']') {
        (host, "")
    } else {
        match host.rsplit_once(':') {
            Some((left, right)) if !right.contains(']') => (left, right),
            _ => (host, ""),
        }
    };
    let first_port = ports.split([',', '-']).next().unwrap_or_default();
    if !first_port.bytes().all(|byte| byte.is_ascii_digit())
        || (!ports.is_empty() && first_port.is_empty())
    {
        return None;
    }
    let (parse_host, server) = match host.strip_prefix('[') {
        Some(bracketed) => {
            let inner = bracketed.strip_suffix(']')?;
            if !valid_url_escapes(inner) {
                return None;
            }
            let address = inner.split_once("%25").map_or(inner, |(ip, _)| ip);
            (format!("[{address}]"), unescape(inner))
        }
        None => (host.to_owned(), unescape(host)),
    };
    let location = if userinfo.is_empty() {
        parse_host
    } else {
        format!("{userinfo}@{parse_host}")
    };
    // Keep the original port string for the weak integer decoder, including a leading zero.
    let link = parse_uri(&format!("{location}{path}#{fragment}"))?;
    hostname(&link)?;
    let name = unique_name(
        names,
        unescape(link.fragment().unwrap_or_default()).into_owned(),
    );
    let query: Vec<_> = query
        .split('&')
        .filter(|field| !field.contains(';') && valid_url_escapes(field))
        .flat_map(|field| url::form_urlencoded::parse(field.as_bytes()))
        .collect();
    let get = |key| {
        query
            .iter()
            .find(|(name, _)| name == key)
            .map_or("", |(_, value)| value.as_ref())
    };

    let mut definition = Definition::from([
        ("name".to_owned(), DynValue::String(name)),
        ("type".to_owned(), text("hysteria2")),
        ("server".to_owned(), text(&server)),
        ("port".to_owned(), text(nonempty(first_port, "443"))),
        ("obfs".to_owned(), text(get("obfs"))),
        ("obfs-password".to_owned(), text(get("obfs-password"))),
        ("sni".to_owned(), text(get("sni"))),
        ("fingerprint".to_owned(), text(get("pinSHA256"))),
        ("up".to_owned(), text(get("up"))),
        ("down".to_owned(), text(get("down"))),
        (
            "skip-cert-verify".to_owned(),
            DynValue::Bool(go_bool(get("insecure")).unwrap_or(false)),
        ),
    ]);
    if ports != first_port {
        definition.insert("ports".to_owned(), text(ports));
    }
    insert_alpn(&mut definition, get("alpn"));

    if realm {
        let server_url = if first_port.is_empty() {
            format!("https://{host}")
        } else {
            format!("https://{host}:{first_port}")
        };
        let mut options = Definition::from([
            ("enable".to_owned(), DynValue::Bool(true)),
            ("server-url".to_owned(), text(&server_url)),
        ]);
        let id = unescape(path.strip_prefix('/').unwrap_or(path));
        if !id.is_empty() {
            options.insert("realm-id".to_owned(), text(&id));
        }
        if !userinfo.is_empty() {
            options.insert("token".to_owned(), text(&unescape(userinfo)));
        }
        let stun: Vec<_> = query
            .iter()
            .filter(|(key, _)| key == "stun")
            .map(|(_, value)| text(value))
            .collect();
        if !stun.is_empty() {
            options.insert("stun-servers".to_owned(), DynValue::Seq(stun));
        }
        definition.insert("realm-opts".to_owned(), DynValue::Map(options));
        let password = get("auth");
        if !password.is_empty() {
            definition.insert("password".to_owned(), text(password));
        }
    } else if !userinfo.is_empty() {
        if !valid_url_escapes(userinfo) {
            return None;
        }
        definition.insert(
            "password".to_owned(),
            subscription_string(percent_decode_str(userinfo).collect()),
        );
    }
    Some(definition)
}

fn tuic(body: &str, names: &mut HashMap<String, usize>) -> Option<Definition> {
    let (without_fragment, fragment) = body.split_once('#').unwrap_or((body, ""));
    let (location, query) = without_fragment
        .split_once('?')
        .unwrap_or((without_fragment, ""));
    let (authority, path) = location.split_at(location.find('/').unwrap_or(location.len()));
    let (has_user, userinfo, host_port) = match authority.rsplit_once('@') {
        Some((user, host)) => (true, user, host),
        None => (false, "", authority),
    };
    let (host, port) = if !host_port.ends_with(']')
        && let Some((host, port)) = host_port.rsplit_once(':')
    {
        if !port.bytes().all(|byte| byte.is_ascii_digit()) {
            return None;
        }
        (host, port)
    } else {
        (host_port, "")
    };
    let rebuilt = if has_user {
        format!("{userinfo}@{host}{path}#{fragment}")
    } else {
        format!("{host}{path}#{fragment}")
    };
    let link = parse_uri(&rebuilt)?;
    hostname(&link)?;
    let server = unescape(host.trim_start_matches('[').trim_end_matches(']'));
    let name = unique_name(
        names,
        unescape(link.fragment().unwrap_or_default()).into_owned(),
    );

    let mut values = HashMap::new();
    for field in query.split('&') {
        if field.contains(';') || !valid_url_escapes(field) {
            continue;
        }
        let (key, value) = field.split_once('=').unwrap_or((field, ""));
        let key = unescape(&key.replace('+', " ")).into_owned();
        values
            .entry(key)
            .or_insert_with(|| unescape(&value.replace('+', " ")).into_owned());
    }
    let get = |key| values.get(key).map_or("", String::as_str);

    let mut definition = Definition::from([
        ("name".to_owned(), DynValue::String(name)),
        ("type".to_owned(), text("tuic")),
        ("server".to_owned(), text(&server)),
        ("port".to_owned(), text(port)),
        ("udp".to_owned(), DynValue::Bool(true)),
    ]);
    if let Some((uuid, password)) = userinfo.split_once(':') {
        definition.insert(
            "uuid".to_owned(),
            subscription_string(percent_decode_str(uuid).collect()),
        );
        definition.insert(
            "password".to_owned(),
            subscription_string(percent_decode_str(password).collect()),
        );
    } else {
        definition.insert(
            "token".to_owned(),
            subscription_string(percent_decode_str(userinfo).collect()),
        );
    }
    insert_text(
        &mut definition,
        "congestion-controller",
        get("congestion_control"),
    );
    insert_alpn(&mut definition, get("alpn"));
    insert_text(&mut definition, "sni", get("sni"));
    if get("disable_sni") == "1" {
        definition.insert("disable-sni".to_owned(), DynValue::Bool(true));
    }
    insert_text(&mut definition, "udp-relay-mode", get("udp_relay_mode"));
    Some(definition)
}

fn websocket_options(
    definition: &mut Definition,
    network: &str,
    path: &str,
    host: &str,
    user_agent: &str,
) -> Definition {
    let mut headers = Definition::new();
    insert_text(&mut headers, "Host", host);
    insert_text(&mut headers, "User-Agent", user_agent);
    let mut options = Definition::from([
        ("path".to_owned(), text(path)),
        ("headers".to_owned(), DynValue::Map(headers)),
    ]);
    if network == "httpupgrade" {
        definition.insert("network".to_owned(), text("ws"));
        options.insert("v2ray-http-upgrade".to_owned(), DynValue::Bool(true));
    }
    options
}

fn grpc_options(service_name: &str) -> DynValue {
    DynValue::Map(Definition::from([(
        "grpc-service-name".to_owned(),
        text(service_name),
    )]))
}

fn insert_text(definition: &mut Definition, key: &str, value: &str) {
    if !value.is_empty() {
        definition.insert(key.to_owned(), text(value));
    }
}

fn insert_alpn(definition: &mut Definition, value: &str) {
    if !value.is_empty() {
        definition.insert(
            "alpn".to_owned(),
            DynValue::Seq(value.split(',').map(text).collect()),
        );
    }
}

fn go_bool(value: &str) -> Option<bool> {
    match value {
        "1" | "t" | "T" | "true" | "TRUE" | "True" => Some(true),
        "0" | "f" | "F" | "false" | "FALSE" | "False" => Some(false),
        _ => None,
    }
}

fn hostname(link: &Url) -> Option<&str> {
    Some(
        link.host_str()?
            .trim_start_matches('[')
            .trim_end_matches(']'),
    )
}

fn proxy_definition(kind: &str, name: String, server: &str, port: &str) -> Definition {
    Definition::from([
        ("name".to_owned(), DynValue::String(name)),
        ("type".to_owned(), text(kind)),
        ("server".to_owned(), text(server)),
        ("port".to_owned(), text(port)),
    ])
}

type QueryValues<'a> = HashMap<Cow<'a, str>, Cow<'a, str>>;

fn query_values(link: &Url) -> QueryValues<'_> {
    // Go parses RawQuery separately, skipping an invalid field and reading the rest.
    first_values(query_pairs(link.query().unwrap_or_default()))
}

fn query_pairs(raw: &str) -> impl Iterator<Item = (Cow<'_, str>, Cow<'_, str>)> {
    raw.split('&')
        .filter(|field| !field.contains(';') && valid_url_escapes(field))
        .flat_map(|field| url::form_urlencoded::parse(field.as_bytes()))
}

fn first_values<'a>(
    pairs: impl IntoIterator<Item = (Cow<'a, str>, Cow<'a, str>)>,
) -> QueryValues<'a> {
    let mut values = HashMap::new();
    for (key, value) in pairs {
        values.entry(key).or_insert(value);
    }
    values
}

fn query_text<'a>(values: &'a QueryValues<'_>, key: &str) -> &'a str {
    values.get(key).map_or("", Cow::as_ref)
}

fn nonempty<'a>(value: &'a str, default: &'a str) -> &'a str {
    if value.is_empty() { default } else { value }
}

fn text(value: &str) -> DynValue {
    DynValue::String(value.to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::engine::general_purpose::STANDARD;

    fn check_vectors(vectors: &str) {
        for (index, line) in vectors.lines().enumerate() {
            let case: serde_json::Value = serde_json::from_str(line).unwrap();
            let input = case["input"].as_str().unwrap();
            match convert(input.as_bytes()) {
                Ok(proxies) => assert_eq!(
                    serde_json::to_value(proxies).unwrap(),
                    case["proxies"],
                    "subscription case {}",
                    index + 1,
                ),
                Err(error) => assert_eq!(case["error"], error, "case {}", index + 1),
            }
        }
    }

    #[test]
    fn share_links_preserve_go_hostnames_credentials_and_raw_ports() {
        check_vectors(include_str!(
            "../../../../tests/fixtures/subscription-authority-vectors.jsonl"
        ));
    }

    #[test]
    fn xhttp_share_links_match_the_pinned_extra_and_download_options() {
        check_vectors(include_str!(
            "../../../../tests/fixtures/subscription-xhttp-vectors.jsonl"
        ));
    }

    #[test]
    fn v2rayn_links_preserve_raw_fields_and_normalize_valid_websocket_queries() {
        check_vectors(include_str!(
            "../../../../tests/fixtures/subscription-v2rayn-vectors.jsonl"
        ));
    }

    #[test]
    fn subscription_urls_skip_invalid_query_fields_only() {
        let url = parse_uri(
            "node.test:443/?path=%GG&path=%2Fbridge&path=%2Fignored&type=ws;note=x&type=ws&data=a%3Bb#Node",
        )
        .unwrap();
        let query = query_values(&url);
        assert_eq!(query_text(&query, "path"), "/bridge");
        assert_eq!(query_text(&query, "type"), "ws");
        assert_eq!(query_text(&query, "data"), "a;b");
        assert_eq!(url.fragment(), Some("Node"));
        assert!(parse_uri("node.test:443/%GG?path=ok#Node").is_none());
        assert!(parse_uri("node.test:443/?path=ok#%GG").is_none());
    }

    #[test]
    fn hysteria_subscription_matches_go_url_fields() {
        let input = concat!(
            "HyStErIa://EXAMPLE.test:01234/?peer=localhost&auth=h%00%FF&auth=ignore",
            "&up=600+Mbps&down=&downmbps=960&alpn=hysteria,other&junk=%GG&bad=skip;this&insecure=True#Node%20%2B\n",
            "hysteria://[0:0:0:0:0:0:0:1]:443/?auth=%2B%2F&protocol=wechat-video",
            "&obfs=%00fixture%FF&upmbps=600&down=960&insecure=0#Node%20%2B\n",
            "hysteria://x.test?up=600&down=960\n",
            "hysteria://x.test:441#bad%GG",
        );
        let definitions = convert(input.as_bytes()).unwrap();
        let [first, second, third] = definitions.as_slice() else {
            panic!("expected three Hysteria links");
        };
        assert_eq!(first.get("name"), Some(&text("Node +")));
        assert_eq!(first.get("server"), Some(&text("EXAMPLE.test")));
        assert_eq!(first.get("port"), Some(&text("01234")));
        assert_eq!(
            first.get("auth_str"),
            Some(&DynValue::ByteString(b"h\0\xff".to_vec()))
        );
        assert_eq!(first.get("sni"), Some(&text("localhost")));
        assert_eq!(first.get("up"), Some(&text("600 Mbps")));
        assert_eq!(first.get("down"), Some(&text("960")));
        assert_eq!(
            first.get("alpn"),
            Some(&DynValue::Seq(vec![text("hysteria"), text("other")]))
        );
        assert_eq!(first.get("skip-cert-verify"), Some(&DynValue::Bool(true)));
        assert_eq!(second.get("name"), Some(&text("Node +-01")));
        assert_eq!(second.get("server"), Some(&text("0:0:0:0:0:0:0:1")));
        assert_eq!(second.get("protocol"), Some(&text("wechat-video")));
        assert_eq!(second.get("auth_str"), Some(&text("+/")));
        assert_eq!(
            second.get("obfs"),
            Some(&DynValue::ByteString(b"\0fixture\xff".to_vec()))
        );
        assert_eq!(second.get("skip-cert-verify"), Some(&DynValue::Bool(false)));
        assert_eq!(third.get("name"), Some(&text("")));
        assert_eq!(third.get("port"), Some(&text("")));
    }

    #[test]
    fn hysteria2_links_preserve_go_ports_userinfo_and_realm_fields() {
        let definitions = convert(concat!(
            "Hy2://a%40b:c%3ad@EXAMPLE.test:01234,2000-2001/?insecure=True&obfs=salamander&",
            "obfs-password=p+q&alpn=h3,h4&sni=echo.test&unrelated=%GG#HY%20URI\r\n",
            "hysteria2://secret@[2001:db8::1]/?insecure=false#HY%20URI\r\n",
            "hy2+realm://tok%3Aen@rdv.example:8443/room%2Fname?auth=client+key&stun=one:3478&stun=two:3478#realm\n",
            "hysteria2://letmein@[2001:db8::1]:443,5000-6000/?sni=example.com#hop-v6\n",
            "hysteria2://letmein@[fe80::1%25eth0]:443,5000-6000/?sni=example.com#zone-v6\n",
            "hy2://test%20%2B%2F%3A%40%23%3F%25@192.0.2.1:443/#escaped\n",
            "hy2://test%252F@192.0.2.1:443/#pct\n",
            "hy2://test+value@192.0.2.1:443/#plus\n",
        ).as_bytes()).unwrap();
        let [hopping, ipv6, realm, hop_v6, zone_v6, escaped, pct, plus] = definitions.as_slice()
        else {
            panic!("expected eight Hysteria 2 links, got {}", definitions.len());
        };
        assert_eq!(hopping["name"], text("HY URI"));
        assert_eq!(hopping["server"], text("EXAMPLE.test"));
        assert_eq!(hopping["port"], text("01234"));
        assert_eq!(hopping["ports"], text("01234,2000-2001"));
        assert_eq!(hopping["password"], text("a@b:c:d"));
        assert_eq!(hopping["obfs-password"], text("p q"));
        assert_eq!(hopping["alpn"], DynValue::Seq(vec![text("h3"), text("h4")]));
        assert_eq!(ipv6["server"], text("2001:db8::1"));
        assert_eq!(ipv6["port"], text("443"));
        assert_eq!(ipv6["name"], text("HY URI-01"));
        assert_eq!(realm["password"], text("client key"));
        let DynValue::Map(options) = &realm["realm-opts"] else {
            panic!("realm options were dropped");
        };
        assert_eq!(options["server-url"], text("https://rdv.example:8443"));
        assert_eq!(options["token"], text("tok:en"));
        assert_eq!(options["realm-id"], text("room/name"));
        assert_eq!(
            options["stun-servers"],
            DynValue::Seq(vec![text("one:3478"), text("two:3478")])
        );
        assert_eq!(hop_v6["server"], text("2001:db8::1"));
        assert_eq!(hop_v6["port"], text("443"));
        assert_eq!(hop_v6["ports"], text("443,5000-6000"));
        assert_eq!(zone_v6["server"], text("fe80::1%eth0"));
        assert_eq!(zone_v6["port"], text("443"));
        assert_eq!(zone_v6["ports"], text("443,5000-6000"));
        assert_eq!(escaped["password"], text("test +/:@#?%"));
        assert_eq!(pct["password"], text("test%2F"));
        assert_eq!(plus["password"], text("test+value"));
    }

    #[test]
    fn ssr_keeps_reference_fields_and_skips_invalid_queries() {
        let field_prefix = "EXAMPLE.test:01234:origin:aes-128-cfb:plain:";
        let input = [
            "+/8/?remarks=Tm9kZQ&remarks=SWdub3JlZA&obfsparam=YWJjLys&protoparam=VGVzdA%3D%3D&uot=1",
            "YQ==/?remarks=Tm9kZQ&protoparam=YWJj",
            "eA/?",
            "eA/?remarks=Tm9kZQ&ignored=%q0",
            "eA/?remarks=Tm9kZQ;discard=1",
        ]
        .map(|fields| format!("ssr://{}", STANDARD.encode(format!("{field_prefix}{fields}"))))
        .join("\r\n");
        let definitions = convert(input.as_bytes()).unwrap();
        let [first, second, third] = definitions.as_slice() else {
            panic!("expected three SSR definitions, got {}", definitions.len());
        };
        assert_eq!(first.get("name"), Some(&text("Node")));
        assert_eq!(first.get("server"), Some(&text("EXAMPLE.test")));
        assert_eq!(first.get("port"), Some(&text("01234")));
        assert_eq!(
            first.get("password"),
            Some(&DynValue::ByteString(vec![0xfb, 0xff]))
        );
        assert_eq!(first.get("obfs-param"), Some(&text("abc/+")));
        assert_eq!(first.get("protocol-param"), None);
        assert_eq!(first.get("udp"), Some(&DynValue::Bool(true)));
        assert_eq!(first.get("udp-over-tcp"), None);
        assert_eq!(second.get("name"), Some(&text("Node-01")));
        assert_eq!(second.get("password"), Some(&text("")));
        assert_eq!(second.get("protocol-param"), Some(&text("abc")));
        assert_eq!(third.get("name"), Some(&text("")));
    }

    #[test]
    fn tuic_links_preserve_v5_v4_credentials_ports_and_query_fields() {
        let input = concat!(
            "TuIc://00112233-4455-6677-8899-aabbccddeeff:p%3As+w@EXAMPLE.test:01234/",
            "?congestion_control=bbr&alpn=h3,tuic-alt&sni=echo.test&disable_sni=1",
            "&udp_relay_mode=quic&ignored=%GG&bad=skip;this#TUIC%20v5\r\n",
            "tuic://my%20token@[::1]:8443?congestion_control=cubic&disable_sni=0#TUIC%20v5\n",
            "tuic://00112233-4455-6677-8899-aabbccddeeff:@127.0.0.1:443#empty-pass\n",
            "tuic://bad@[::1]:abc#invalid-port\n",
        );
        let definitions = convert(input.as_bytes()).unwrap();
        let [v5, v4, empty_pass] = definitions.as_slice() else {
            panic!("expected three TUIC links, got {}", definitions.len());
        };
        assert_eq!(v5["name"], text("TUIC v5"));
        assert_eq!(v5["type"], text("tuic"));
        assert_eq!(v5["server"], text("EXAMPLE.test"));
        assert_eq!(v5["port"], text("01234"));
        assert_eq!(v5["udp"], DynValue::Bool(true));
        assert_eq!(v5["uuid"], text("00112233-4455-6677-8899-aabbccddeeff"));
        assert_eq!(v5["password"], text("p:s+w"));
        assert_eq!(v5.get("token"), None);
        assert_eq!(v5["congestion-controller"], text("bbr"));
        assert_eq!(
            v5["alpn"],
            DynValue::Seq(vec![text("h3"), text("tuic-alt")])
        );
        assert_eq!(v5["sni"], text("echo.test"));
        assert_eq!(v5["disable-sni"], DynValue::Bool(true));
        assert_eq!(v5["udp-relay-mode"], text("quic"));

        assert_eq!(v4["name"], text("TUIC v5-01"));
        assert_eq!(v4["server"], text("::1"));
        assert_eq!(v4["port"], text("8443"));
        assert_eq!(v4["token"], text("my token"));
        assert_eq!(v4.get("uuid"), None);
        assert_eq!(v4["congestion-controller"], text("cubic"));
        assert_eq!(v4.get("disable-sni"), None);

        assert_eq!(empty_pass["name"], text("empty-pass"));
        assert_eq!(
            empty_pass["uuid"],
            text("00112233-4455-6677-8899-aabbccddeeff")
        );
        assert_eq!(empty_pass["password"], text(""));
    }

    #[test]
    fn trojan_ws_and_httpupgrade_links_preserve_host_header() {
        for (link, expected_host, http_upgrade) in [
            (
                "trojan://secret@192.0.2.1:443?security=tls&type=ws&host=cdn.example.com&path=%2Fws#trojan-ws",
                Some("cdn.example.com"),
                false,
            ),
            (
                "trojan://secret@192.0.2.1:443?security=tls&sni=front.example.com&type=ws&host=cdn.example.com&path=%2Fws#trojan-ws",
                Some("cdn.example.com"),
                false,
            ),
            (
                "trojan://secret@192.0.2.1:443?security=tls&type=ws&path=%2Fws#trojan-ws",
                None,
                false,
            ),
            (
                "trojan://secret@192.0.2.1:443?security=tls&type=httpupgrade&host=cdn.example.com&path=%2Fup#trojan-up",
                Some("cdn.example.com"),
                true,
            ),
        ] {
            let definitions = convert(link.as_bytes()).unwrap();
            assert_eq!(definitions.len(), 1);
            assert_eq!(definitions[0]["network"], text("ws"));
            let DynValue::Map(ws_opts) = &definitions[0]["ws-opts"] else {
                panic!("missing ws-opts");
            };
            assert_eq!(
                ws_opts.get("v2ray-http-upgrade"),
                http_upgrade.then_some(&DynValue::Bool(true))
            );
            let DynValue::Map(headers) = &ws_opts["headers"] else {
                panic!("missing ws-opts.headers");
            };
            assert_eq!(
                headers.get("Host"),
                expected_host.map(text).as_ref(),
                "{link}"
            );
        }
    }

    #[test]
    fn legacy_ss_share_links_decode_padded_and_url_safe_base64() {
        use base64::engine::general_purpose::{STANDARD_NO_PAD, URL_SAFE, URL_SAFE_NO_PAD};

        let plain = b"aes-256-gcm:~~~~@192.0.2.1:8888";
        for encoded in [
            STANDARD.encode(plain),
            STANDARD_NO_PAD.encode(plain),
            URL_SAFE.encode(plain),
            URL_SAFE_NO_PAD.encode(plain),
        ] {
            let link = format!("ss://{encoded}#ss-legacy");
            let definitions = convert(link.as_bytes()).unwrap();
            assert_eq!(definitions.len(), 1, "{link}");
            assert_eq!(definitions[0]["server"], text("192.0.2.1"));
            assert_eq!(definitions[0]["port"], text("8888"));
            assert_eq!(definitions[0]["cipher"], text("aes-256-gcm"));
            assert_eq!(definitions[0]["password"], text("~~~~"));
        }
    }
}
