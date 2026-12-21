//! Secret and subscription-token redaction for lint diagnostics.
//!
//! Ensures that controller secrets, proxy credentials, age keys, TLS private keys,
//! auth headers, and subscription URL tokens never appear in human or JSON lint output.

use std::collections::BTreeSet;

use mahoro_common::structure::DynValue;
use regex::Regex;

use crate::config::RawConfig;

use super::yaml_ast::YamlNode;

const REDACTED: &str = "<redacted>";

/// Keys whose scalar values must be treated as sensitive secrets.
const SENSITIVE_KEYS: &[&str] = &[
    "secret",
    "password",
    "uuid",
    "psk",
    "token",
    "private-key",
    "private_key",
    "auth-str",
    "auth_str",
    "obfs-password",
    "obfs_password",
    "age-secret-key",
    "age_secret_key",
    "ca-passphrase",
    "ca_passphrase",
    "ech-key",
    "ech_key",
    "auth-key",
    "auth_key",
    "pre-shared-key",
    "pre_shared_key",
    "key",
    "authorization",
    "proxy-authorization",
    "cookie",
    "set-cookie",
    "x-api-key",
    "api-key",
];

/// Collects secret values and subscription tokens so diagnostics never leak them.
#[derive(Debug, Default)]
pub(crate) struct Redactor {
    /// Sorted longest-first so compound secrets (like full subscription URLs) are redacted
    /// before shorter substrings.
    literals: Vec<String>,
}

impl Redactor {
    pub(crate) fn from_inputs(raw: Option<&RawConfig>, ast: Option<&YamlNode>) -> Self {
        let mut set = BTreeSet::new();
        if let Some(raw) = raw {
            collect_from_raw(raw, &mut set);
        }
        if let Some(node) = ast {
            collect_from_ast(node, false, &mut set);
        }
        let mut literals: Vec<String> = set.into_iter().filter(|s| s.len() >= 4).collect();
        literals.sort_by(|a, b| b.len().cmp(&a.len()).then_with(|| a.cmp(b)));
        Self { literals }
    }

    /// Returns a copy of `text` with all collected secrets, subscription URLs/tokens,
    /// bearer/basic credentials, and age secret keys scrubbed.
    pub(crate) fn redact(&self, text: &str) -> String {
        let mut out = text.to_owned();
        for secret in &self.literals {
            if out.contains(secret.as_str()) {
                out = out.replace(secret.as_str(), REDACTED);
            }
        }
        out = redact_patterns(&out);
        out
    }

    /// Formats a URL safely by keeping only its scheme and host (never userinfo, path tokens, or query).
    pub(crate) fn sanitize_url(raw_url: &str) -> String {
        match url::Url::parse(raw_url) {
            Ok(parsed) => match parsed.host_str() {
                Some(host) => match parsed.port() {
                    Some(port) => format!("{}://{host}:{port}/<redacted>", parsed.scheme()),
                    None => format!("{}://{host}/<redacted>", parsed.scheme()),
                },
                None => format!("{}://<redacted>", parsed.scheme()),
            },
            Err(_) => REDACTED.to_owned(),
        }
    }
}

/// Returns `true` if `key` names a credential, secret, key, or auth header field.
pub(crate) fn is_sensitive_key(key: &str) -> bool {
    let lower = key.to_ascii_lowercase();
    SENSITIVE_KEYS.iter().any(|k| *k == lower)
}

fn push_secret(set: &mut BTreeSet<String>, value: &str) {
    let trimmed = value.trim();
    if trimmed.len() >= 4 {
        set.insert(trimmed.to_owned());
    }
}

fn push_url_tokens(set: &mut BTreeSet<String>, raw_url: &str) {
    let trimmed = raw_url.trim();
    if trimmed.is_empty() {
        return;
    }
    push_secret(set, trimmed);
    if let Ok(parsed) = url::Url::parse(trimmed) {
        if !parsed.username().is_empty() {
            push_secret(set, parsed.username());
        }
        if let Some(password) = parsed.password() {
            push_secret(set, password);
        }
        if let Some(query) = parsed.query() {
            push_secret(set, query);
            for (_, v) in parsed.query_pairs() {
                push_secret(set, v.as_ref());
            }
        }
        if let Some(fragment) = parsed.fragment() {
            push_secret(set, fragment);
        }
    }
}

fn collect_from_raw(raw: &RawConfig, set: &mut BTreeSet<String>) {
    push_secret(set, &raw.secret);
    push_secret(set, &raw.ss_config);
    push_secret(set, &raw.vmess_config);
    for entry in &raw.authentication {
        push_secret(set, entry);
        if let Some((_, pass)) = entry.split_once(':') {
            push_secret(set, pass);
        }
    }
    push_secret(set, &raw.tls.private_key);
    push_secret(set, &raw.tls.ech_key);
    push_secret(set, &raw.tuic_server.private_key);
    push_secret(set, &raw.tuic_server.ech_key);
    for token in &raw.tuic_server.token {
        push_secret(set, token);
    }
    for (user, pass) in &raw.tuic_server.users {
        push_secret(set, user);
        push_secret(set, pass);
    }
    push_secret(set, &raw.mitm.ca_key);
    push_secret(set, &raw.mitm.ca_passphrase);

    for provider in raw.proxy_providers.values() {
        collect_from_dyn_map(provider, true, set);
    }
    for provider in raw.rule_providers.values() {
        collect_from_dyn_map(provider, true, set);
    }
    for proxy in &raw.proxies {
        collect_from_dyn_map(proxy, false, set);
    }
    for listener in &raw.listeners {
        collect_from_dyn_map(listener, false, set);
    }
    for module in &raw.modules {
        if let Some(url) = &module.url {
            push_url_tokens(set, url);
        }
    }
    for ns in raw
        .dns
        .nameserver
        .iter()
        .chain(&raw.dns.fallback)
        .chain(&raw.dns.default_nameserver)
        .chain(&raw.dns.proxy_server_nameserver)
        .chain(&raw.dns.direct_nameserver)
    {
        if ns.contains('@') || ns.contains('?') {
            push_url_tokens(set, ns);
        }
    }
}

fn collect_from_dyn_map(
    map: &indexmap::IndexMap<String, DynValue>,
    treat_url_as_secret: bool,
    set: &mut BTreeSet<String>,
) {
    for (k, v) in map {
        let lower = k.to_ascii_lowercase();
        if treat_url_as_secret && lower == "url" {
            if let DynValue::String(url) = v {
                push_url_tokens(set, url);
            }
            continue;
        }
        if is_sensitive_key(&lower) {
            collect_dyn_scalars(v, set);
            continue;
        }
        if matches!(lower.as_str(), "header" | "headers")
            && let DynValue::Map(headers) = v
        {
            for (hk, hv) in headers {
                if is_sensitive_key(hk) {
                    collect_dyn_scalars(hv, set);
                }
            }
            continue;
        }
        if let DynValue::Map(nested) = v {
            collect_from_dyn_map(nested, false, set);
        } else if let DynValue::Seq(items) = v {
            for item in items {
                if let DynValue::Map(nested) = item {
                    collect_from_dyn_map(nested, false, set);
                }
            }
        }
    }
}

fn collect_dyn_scalars(value: &DynValue, set: &mut BTreeSet<String>) {
    match value {
        DynValue::String(s) => {
            push_secret(set, s);
            if let Some((_, rest)) = s.split_once(' ') {
                push_secret(set, rest);
            }
        }
        DynValue::Seq(items) => {
            for item in items {
                collect_dyn_scalars(item, set);
            }
        }
        DynValue::Map(entries) => {
            for (_, v) in entries {
                collect_dyn_scalars(v, set);
            }
        }
        _ => {}
    }
}

fn collect_from_ast(node: &YamlNode, in_provider: bool, set: &mut BTreeSet<String>) {
    match node {
        YamlNode::Map(entries) => {
            for (k, v) in entries {
                let key = k.value.as_str();
                let lower = key.to_ascii_lowercase();
                if in_provider && lower == "url" {
                    if let Some(url) = v.value.as_str() {
                        push_url_tokens(set, url);
                    }
                    continue;
                }
                if is_sensitive_key(&lower) {
                    collect_ast_scalars(&v.value, set);
                    continue;
                }
                let child_in_provider = in_provider
                    || matches!(
                        lower.as_str(),
                        "proxy-providers" | "rule-providers" | "modules"
                    );
                collect_from_ast(&v.value, child_in_provider, set);
            }
        }
        YamlNode::Seq(items) => {
            for item in items {
                collect_from_ast(&item.value, in_provider, set);
            }
        }
        _ => {}
    }
}

fn collect_ast_scalars(node: &YamlNode, set: &mut BTreeSet<String>) {
    match node {
        YamlNode::String(s) => {
            push_secret(set, s);
            if let Some((_, rest)) = s.split_once(' ') {
                push_secret(set, rest);
            }
        }
        YamlNode::Seq(items) => {
            for item in items {
                collect_ast_scalars(&item.value, set);
            }
        }
        YamlNode::Map(entries) => {
            for (_, v) in entries {
                collect_ast_scalars(&v.value, set);
            }
        }
        _ => {}
    }
}

fn redact_patterns(input: &str) -> String {
    use std::sync::LazyLock;

    static AGE_KEY: LazyLock<Regex> =
        LazyLock::new(|| Regex::new(r"AGE-SECRET-KEY-1[0-9A-Z]+").unwrap());
    static BEARER: LazyLock<Regex> =
        LazyLock::new(|| Regex::new(r"(?i)(Bearer|Basic)\s+[A-Za-z0-9._~+/=-]+").unwrap());
    static URL_USERINFO: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r"(https?|socks5h?|ss|vmess|vless|trojan)://[^\s/@]+@").unwrap()
    });
    static URL_QUERY_TOKEN: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r"(?i)([?&](?:token|key|secret|password|auth|access_token|api_key|flag_token)=)[^&#\s]+")
            .unwrap()
    });

    let step1 = AGE_KEY.replace_all(input, REDACTED);
    let step2 = BEARER.replace_all(&step1, "$1 <redacted>");
    let step3 = URL_USERINFO.replace_all(&step2, "$1://<redacted>@");
    let step4 = URL_QUERY_TOKEN.replace_all(&step3, "${1}<redacted>");
    step4.into_owned()
}
