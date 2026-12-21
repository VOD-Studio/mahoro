//! Redaction and sanitization rules for connection trace hosts, endpoints, and diagnostic text.

use std::net::IpAddr;

/// Maximum character/byte ceiling for a single sanitized text/error field.
pub const MAX_SANITIZED_TEXT_BYTES: usize = 256;
/// Maximum number of resolved IP addresses retained inside a single DNS lookup event.
pub const MAX_DNS_TRACE_IPS: usize = 4;
/// Placeholder written over redacted credential or query values.
pub const REDACTED_TOKEN: &str = "[REDACTED]";

/// Sanitizes a host or IP string for safe trace display.
///
/// Strips any accidental scheme, userinfo (`user:pass@`), path, query string, or fragment,
/// and caps output length.
#[must_use]
pub fn sanitize_host(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return String::new();
    }
    let without_scheme = trimmed.split_once("://").map_or(trimmed, |(_, rest)| rest);
    // Strip path/query/fragment before checking for `@` so `@` in a query never confuses host extraction.
    let authority = without_scheme
        .split(['/', '?', '#'])
        .next()
        .unwrap_or_default();
    let host_part = authority
        .rsplit_once('@')
        .map_or(authority, |(_, host)| host);
    truncate_utf8(host_part.trim(), MAX_SANITIZED_TEXT_BYTES)
}

/// Formats a sanitized `host:port` (or `[ipv6]:port`) destination without credentials or queries.
#[must_use]
pub fn sanitize_destination(host: &str, dst_ip: Option<IpAddr>, port: u16) -> String {
    let clean_host = sanitize_host(host);
    if !clean_host.is_empty() {
        if clean_host.parse::<std::net::Ipv6Addr>().is_ok() {
            return format!("[{clean_host}]:{port}");
        }
        return format!("{clean_host}:{port}");
    }
    match dst_ip {
        Some(IpAddr::V6(v6)) => format!("[{v6}]:{port}"),
        Some(IpAddr::V4(v4)) => format!("{v4}:{port}"),
        None => format!(":{port}"),
    }
}

/// Formats a sanitized upstream endpoint (`scheme://host:port`) omitting userinfo, paths, and queries.
#[must_use]
pub fn sanitize_upstream_endpoint(scheme: &str, host: &str, port: u16) -> String {
    let clean_host = sanitize_host(host);
    let bare = clean_host
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(&clean_host);
    if bare.contains(':') {
        format!("{scheme}://[{bare}]:{port}")
    } else {
        format!("{scheme}://{bare}:{port}")
    }
}

/// Redacts credentials, URL userinfo, raw query strings, bearer/basic auth tokens, cookies,
/// and secret key-value pairs from arbitrary error or diagnostic text, and caps its byte length.
#[must_use]
pub fn sanitize_trace_text(input: &str) -> String {
    if input.is_empty() {
        return String::new();
    }
    // Replace control characters/newlines with spaces so multi-line headers/scripts cannot smuggle content.
    let normalized: String = input
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect();

    let step1 = redact_urls(&normalized);
    let step2 = redact_auth_schemes(&step1);
    let step3 = redact_sensitive_kv(&step2);
    truncate_utf8(step3.trim(), MAX_SANITIZED_TEXT_BYTES)
}

fn redact_urls(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(scheme_pos) = rest.find("://") {
        let prefix = &rest[..scheme_pos];
        let scheme_start = prefix
            .rfind(|c: char| !(c.is_ascii_alphanumeric() || matches!(c, '+' | '-' | '.')))
            .map_or(0, |idx| idx + 1);
        out.push_str(&rest[..scheme_start]);

        let url_slice = &rest[scheme_start..];
        let url_end = url_slice
            .find(|c: char| c.is_whitespace() || matches!(c, '"' | '\'' | '<' | '>' | ')' | ']'))
            .unwrap_or(url_slice.len());
        let raw_url = &url_slice[..url_end];
        out.push_str(&redact_single_url(raw_url));
        rest = &url_slice[url_end..];
    }
    out.push_str(rest);
    out
}

fn redact_single_url(url: &str) -> String {
    let Some((scheme, after_scheme)) = url.split_once("://") else {
        return url.to_owned();
    };
    let (without_frag, has_frag) = match after_scheme.split_once('#') {
        Some((before, _)) => (before, true),
        None => (after_scheme, false),
    };
    let (without_query, has_query) = match without_frag.split_once('?') {
        Some((before, _)) => (before, true),
        None => (without_frag, false),
    };
    let (authority, path) = match without_query.find('/') {
        Some(idx) => (&without_query[..idx], &without_query[idx..]),
        None => (without_query, ""),
    };
    let clean_authority = match authority.rsplit_once('@') {
        Some((_, host_port)) => format!("{REDACTED_TOKEN}@{host_port}"),
        None => authority.to_owned(),
    };
    let mut result = format!("{scheme}://{clean_authority}{path}");
    if has_query {
        result.push('?');
        result.push_str(REDACTED_TOKEN);
    } else if has_frag {
        result.push('#');
        result.push_str(REDACTED_TOKEN);
    }
    result
}

fn redact_auth_schemes(text: &str) -> String {
    let mut result = text.to_owned();
    for scheme in ["bearer ", "basic ", "digest ", "token "] {
        result = redact_after_prefix_case_insensitive(&result, scheme);
    }
    result
}

fn redact_after_prefix_case_insensitive(text: &str, prefix_lower: &str) -> String {
    let lower = text.to_ascii_lowercase();
    let mut out = String::with_capacity(text.len());
    let mut cursor = 0;
    while let Some(rel) = lower[cursor..].find(prefix_lower) {
        let start = cursor + rel;
        // Require token boundary before the scheme keyword.
        if start > 0 {
            let prev = text.as_bytes()[start - 1] as char;
            if prev.is_ascii_alphanumeric() || prev == '_' || prev == '-' {
                out.push_str(&text[cursor..start + prefix_lower.len()]);
                cursor = start + prefix_lower.len();
                continue;
            }
        }
        let val_start = start + prefix_lower.len();
        out.push_str(&text[cursor..val_start]);
        let rest = &text[val_start..];
        let val_end = rest
            .find(|c: char| c.is_whitespace() || matches!(c, ';' | ',' | '"' | '\'' | ')' | '}'))
            .unwrap_or(rest.len());
        if val_end > 0 {
            out.push_str(REDACTED_TOKEN);
        }
        cursor = val_start + val_end;
    }
    out.push_str(&text[cursor..]);
    out
}

fn redact_sensitive_kv(text: &str) -> String {
    const SENSITIVE_KEYS: &[&str] = &[
        "proxy-authorization",
        "authorization",
        "set-cookie",
        "cookie",
        "access_token",
        "refresh_token",
        "api_key",
        "apikey",
        "password",
        "passwd",
        "secret",
        "token",
        "pass",
        "auth",
        "pwd",
    ];
    let mut current = text.to_owned();
    // Also strip any bare query fragments (`?foo=bar`) that appeared without a URL scheme.
    current = redact_bare_queries(&current);
    for key in SENSITIVE_KEYS {
        current = redact_key_values(&current, key);
    }
    current
}

fn redact_bare_queries(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let bytes = text.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'?' {
            let rest = &text[i + 1..];
            if rest.starts_with(REDACTED_TOKEN) {
                out.push('?');
                out.push_str(REDACTED_TOKEN);
                i += 1 + REDACTED_TOKEN.len();
                continue;
            }
            let end = rest
                .find(|c: char| c.is_whitespace() || matches!(c, '"' | '\'' | ')' | ']' | '>'))
                .unwrap_or(rest.len());
            if rest[..end].contains('=') {
                out.push('?');
                out.push_str(REDACTED_TOKEN);
                i += 1 + end;
                continue;
            }
        }
        let ch = text[i..].chars().next().unwrap_or(' ');
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

fn redact_key_values(text: &str, key_lower: &str) -> String {
    let lower = text.to_ascii_lowercase();
    let mut out = String::with_capacity(text.len());
    let mut cursor = 0;
    while let Some(rel) = lower[cursor..].find(key_lower) {
        let start = cursor + rel;
        if start > 0 {
            let prev = text.as_bytes()[start - 1] as char;
            if prev.is_ascii_alphanumeric() || prev == '_' || prev == '-' {
                out.push_str(&text[cursor..start + key_lower.len()]);
                cursor = start + key_lower.len();
                continue;
            }
        }
        let after_key = start + key_lower.len();
        let tail = &text[after_key..];
        let trimmed_ws = tail.trim_start_matches(' ');
        let ws_len = tail.len() - trimmed_ws.len();
        let Some(sep) = trimmed_ws.chars().next().filter(|&c| c == '=' || c == ':') else {
            out.push_str(&text[cursor..after_key]);
            cursor = after_key;
            continue;
        };
        let sep_pos = after_key + ws_len + sep.len_utf8();
        let val_tail = &text[sep_pos..];
        let leading_ws = val_tail.len() - val_tail.trim_start_matches(' ').len();
        let val_start = sep_pos + leading_ws;
        out.push_str(&text[cursor..val_start]);

        let val_rest = &text[val_start..];
        let val_end = if sep == ':' && (key_lower == "cookie" || key_lower == "set-cookie") {
            val_rest.find(['\r', '\n', ',']).unwrap_or(val_rest.len())
        } else {
            val_rest
                .find(|c: char| {
                    c.is_whitespace() || matches!(c, '&' | ';' | ',' | '"' | '\'' | ')' | '}')
                })
                .unwrap_or(val_rest.len())
        };
        if val_end > 0 {
            out.push_str(REDACTED_TOKEN);
        }
        cursor = val_start + val_end;
    }
    out.push_str(&text[cursor..]);
    out
}

fn truncate_utf8(text: &str, max_bytes: usize) -> String {
    if text.len() <= max_bytes {
        return text.to_owned();
    }
    let suffix = "...";
    let keep = max_bytes.saturating_sub(suffix.len());
    let mut end = keep.min(text.len());
    while end > 0 && !text.is_char_boundary(end) {
        end -= 1;
    }
    let mut out = String::with_capacity(end + suffix.len());
    out.push_str(&text[..end]);
    out.push_str(suffix);
    out
}
