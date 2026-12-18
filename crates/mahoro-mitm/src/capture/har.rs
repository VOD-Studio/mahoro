//! Standards-compliant HAR 1.2 export with transparent decompression and opt-in
//! sensitive credential redaction (`Authorization`, `Proxy-Authorization`, `Cookie`,
//! `Set-Cookie`, and configured `capture.redact-headers`).

use base64::Engine as _;
use serde_json::{Value, json};
use url::Url;

use crate::capture::{CaptureEntry, CapturedBody, REDACTED_VALUE};

const DEFAULT_SENSITIVE_HEADERS: &[&str] = &[
    "authorization",
    "proxy-authorization",
    "cookie",
    "set-cookie",
];

/// Options controlling HAR 1.2 serialization.
#[derive(Clone, Debug)]
pub struct HarExportOptions {
    /// When `true`, scrubs `Authorization`, `Proxy-Authorization`, `Cookie`, `Set-Cookie`,
    /// and `extra_redact_headers` in both `headers[]` and `cookies[]`.
    pub redact: bool,
    /// Additional header names (e.g. `capture.redact-headers`) scrubbed when `redact` is `true`.
    pub extra_redact_headers: Vec<String>,
    /// Creator version string written to `log.creator.version`.
    pub creator_version: String,
    /// Upper bound for transparently decompressing encoded bodies into `content.text`.
    pub max_decode_bytes: usize,
}

impl Default for HarExportOptions {
    fn default() -> Self {
        Self {
            redact: false,
            extra_redact_headers: Vec::new(),
            creator_version: env!("CARGO_PKG_VERSION").to_owned(),
            max_decode_bytes: 16 * 1024 * 1024,
        }
    }
}

/// Serializes `entries` into a standards-compliant HAR 1.2 [`serde_json::Value`].
#[must_use]
pub fn export_har(entries: &[CaptureEntry], options: &HarExportOptions) -> Value {
    let har_entries: Vec<Value> = entries
        .iter()
        .map(|entry| build_har_entry(entry, options))
        .collect();
    json!({
        "log": {
            "version": "1.2",
            "creator": {
                "name": "Mahoro",
                "version": options.creator_version,
            },
            "entries": har_entries,
        }
    })
}

/// Serializes `entries` into a formatted HAR 1.2 JSON string.
pub fn export_har_string(
    entries: &[CaptureEntry],
    options: &HarExportOptions,
) -> Result<String, serde_json::Error> {
    serde_json::to_string(&export_har(entries, options))
}

fn build_har_entry(entry: &CaptureEntry, options: &HarExportOptions) -> Value {
    let url_str = if !entry.effective_url.is_empty() {
        entry.effective_url.as_str()
    } else {
        entry.original_url.as_str()
    };

    let req_headers = format_har_headers(&entry.request_headers, options);
    let resp_headers = format_har_headers(&entry.response_headers, options);
    let req_cookies = parse_request_cookies(&entry.request_headers, options.redact);
    let resp_cookies = parse_response_cookies(&entry.response_headers, options.redact);
    let query_string = parse_query_string(url_str);

    let mut request_obj = json!({
        "method": entry.method,
        "url": url_str,
        "httpVersion": entry.http_version,
        "cookies": req_cookies,
        "headers": req_headers,
        "queryString": query_string,
        "headersSize": -1,
        "bodySize": entry.request_body.total_bytes,
    });
    if let Some(post_data) = build_post_data(&entry.request_body, options) {
        request_obj["postData"] = post_data;
    }

    let redirect_url = entry
        .response_headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case("location"))
        .map_or("", |(_, v)| v.as_str());

    let content_obj = build_response_content(&entry.response_body, options);
    let response_obj = json!({
        "status": entry.response_status.unwrap_or(0),
        "statusText": entry.response_reason.as_deref().unwrap_or(""),
        "httpVersion": entry.http_version,
        "cookies": resp_cookies,
        "headers": resp_headers,
        "content": content_obj,
        "redirectURL": redirect_url,
        "headersSize": -1,
        "bodySize": entry.response_body.total_bytes,
    });

    let wait_ms = entry.timings.ttfb_ms.unwrap_or(0.0).max(0.0);
    let total_ms = entry.timings.total_ms.unwrap_or(wait_ms).max(wait_ms);
    let receive_ms = (total_ms - wait_ms).max(0.0);
    let connect_ms = entry.timings.connect_ms.unwrap_or(-1.0);
    let ssl_ms = entry.timings.tls_ms.unwrap_or(-1.0);

    let mut har_entry = json!({
        "startedDateTime": entry.started_at_iso8601(),
        "time": total_ms,
        "request": request_obj,
        "response": response_obj,
        "cache": {},
        "timings": {
            "blocked": -1,
            "dns": -1,
            "connect": connect_ms,
            "ssl": ssl_ms,
            "send": 0,
            "wait": wait_ms,
            "receive": receive_ms,
        },
    });
    if let Some(ip) = entry.server_ip {
        har_entry["serverIPAddress"] = Value::String(ip.to_string());
    }
    har_entry
}

fn should_redact_header(name: &str, options: &HarExportOptions) -> bool {
    if !options.redact {
        return false;
    }
    if DEFAULT_SENSITIVE_HEADERS
        .iter()
        .any(|s| name.eq_ignore_ascii_case(s))
    {
        return true;
    }
    options
        .extra_redact_headers
        .iter()
        .any(|s| name.eq_ignore_ascii_case(s))
}

fn format_har_headers(headers: &[(String, String)], options: &HarExportOptions) -> Vec<Value> {
    headers
        .iter()
        .map(|(name, value)| {
            let effective_val = if should_redact_header(name, options) {
                REDACTED_VALUE
            } else {
                value.as_str()
            };
            json!({
                "name": name,
                "value": effective_val,
            })
        })
        .collect()
}

fn parse_request_cookies(headers: &[(String, String)], redact: bool) -> Vec<Value> {
    let mut cookies = Vec::new();
    for (name, value) in headers {
        if !name.eq_ignore_ascii_case("cookie") {
            continue;
        }
        for pair in value.split(';') {
            let trimmed = pair.trim();
            if trimmed.is_empty() {
                continue;
            }
            let (cookie_name, cookie_val) = match trimmed.split_once('=') {
                Some((k, v)) => (k.trim(), v.trim()),
                None => (trimmed, ""),
            };
            if cookie_name.is_empty() {
                continue;
            }
            cookies.push(json!({
                "name": cookie_name,
                "value": if redact { REDACTED_VALUE } else { cookie_val },
            }));
        }
    }
    cookies
}

fn parse_response_cookies(headers: &[(String, String)], redact: bool) -> Vec<Value> {
    let mut cookies = Vec::new();
    for (name, value) in headers {
        if !name.eq_ignore_ascii_case("set-cookie") {
            continue;
        }
        let mut parts = value.split(';');
        let Some(first) = parts.next().map(str::trim).filter(|s| !s.is_empty()) else {
            continue;
        };
        let (cookie_name, cookie_val) = match first.split_once('=') {
            Some((k, v)) => (k.trim(), v.trim()),
            None => (first, ""),
        };
        if cookie_name.is_empty() {
            continue;
        }
        let mut obj = json!({
            "name": cookie_name,
            "value": if redact { REDACTED_VALUE } else { cookie_val },
        });
        for attr in parts {
            let attr = attr.trim();
            if attr.is_empty() {
                continue;
            }
            if attr.eq_ignore_ascii_case("httponly") {
                obj["httpOnly"] = Value::Bool(true);
            } else if attr.eq_ignore_ascii_case("secure") {
                obj["secure"] = Value::Bool(true);
            } else if let Some((k, v)) = attr.split_once('=') {
                let k_trim = k.trim();
                let v_trim = v.trim();
                if k_trim.eq_ignore_ascii_case("path") {
                    obj["path"] = Value::String(v_trim.to_owned());
                } else if k_trim.eq_ignore_ascii_case("domain") {
                    obj["domain"] = Value::String(v_trim.to_owned());
                } else if k_trim.eq_ignore_ascii_case("expires") {
                    obj["expires"] = Value::String(v_trim.to_owned());
                }
            }
        }
        cookies.push(obj);
    }
    cookies
}

fn parse_query_string(url_str: &str) -> Vec<Value> {
    let Ok(parsed) = Url::parse(url_str) else {
        return Vec::new();
    };
    parsed
        .query_pairs()
        .map(|(k, v)| {
            json!({
                "name": k.into_owned(),
                "value": v.into_owned(),
            })
        })
        .collect()
}

fn build_post_data(body: &CapturedBody, options: &HarExportOptions) -> Option<Value> {
    if body.data.is_empty() && body.total_bytes == 0 {
        return None;
    }
    let mime_type = body
        .content_type
        .as_deref()
        .unwrap_or("application/octet-stream");
    let decoded = body
        .decode(options.max_decode_bytes)
        .unwrap_or_else(|_| body.data.to_vec());
    let text = match std::str::from_utf8(&decoded) {
        Ok(utf8) if !is_binary_mime(mime_type) => utf8.to_owned(),
        _ => base64::engine::general_purpose::STANDARD.encode(&decoded),
    };
    Some(json!({
        "mimeType": mime_type,
        "text": text,
    }))
}

fn build_response_content(body: &CapturedBody, options: &HarExportOptions) -> Value {
    let mime_type = body
        .content_type
        .as_deref()
        .unwrap_or("application/octet-stream");
    if body.data.is_empty() {
        return json!({
            "size": body.total_bytes,
            "mimeType": mime_type,
            "text": "",
        });
    }

    let decoded = body
        .decode(options.max_decode_bytes)
        .unwrap_or_else(|_| body.data.to_vec());

    if !is_binary_mime(mime_type)
        && let Ok(text) = std::str::from_utf8(&decoded)
    {
        return json!({
            "size": decoded.len(),
            "mimeType": mime_type,
            "text": text,
        });
    }

    let b64 = base64::engine::general_purpose::STANDARD.encode(&decoded);
    json!({
        "size": decoded.len(),
        "mimeType": mime_type,
        "text": b64,
        "encoding": "base64",
    })
}

fn is_binary_mime(content_type: &str) -> bool {
    let media = content_type
        .split(';')
        .next()
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();
    if media.starts_with("image/") && !media.ends_with("+xml") {
        return true;
    }
    media.starts_with("audio/")
        || media.starts_with("video/")
        || media.starts_with("font/")
        || media == "application/octet-stream"
        || media == "application/pdf"
        || media == "application/zip"
        || media == "application/gzip"
}

#[cfg(test)]
mod tests {
    use std::io::Write;
    use std::net::{IpAddr, Ipv4Addr};

    use bytes::Bytes;
    use flate2::Compression;
    use flate2::write::GzEncoder;

    use super::*;
    use crate::capture::{CaptureStatus, CaptureTimings};

    #[test]
    fn exports_valid_har_12_decoding_gzip_encoding_binary_and_redacting_credentials() {
        let mut gz = GzEncoder::new(Vec::new(), Compression::default());
        gz.write_all(br#"{"user":"alice","ok":true}"#).unwrap();
        let gz_bytes = gz.finish().unwrap();

        let text_entry = CaptureEntry {
            id: 1,
            started_at_unix_ms: 1_700_000_000_000,
            timings: CaptureTimings {
                connect_ms: Some(1.5),
                tls_ms: Some(3.0),
                ttfb_ms: Some(10.0),
                total_ms: Some(15.0),
            },
            server_ip: Some(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1))),
            host: "api.example.com".to_owned(),
            port: 443,
            is_tls: true,
            http_version: "HTTP/2.0".to_owned(),
            method: "POST".to_owned(),
            original_url: "https://api.example.com/v1/login?lang=en".to_owned(),
            effective_url: "https://api.example.com/v1/login?lang=en".to_owned(),
            request_headers: vec![
                ("authorization".to_owned(), "Bearer top-secret".to_owned()),
                (
                    "proxy-authorization".to_owned(),
                    "Basic c2VjcmV0".to_owned(),
                ),
                ("cookie".to_owned(), "session=abc123; theme=dark".to_owned()),
                ("x-api-token".to_owned(), "custom-secret".to_owned()),
                ("x-request-id".to_owned(), "req-42".to_owned()),
            ],
            request_body: CapturedBody {
                data: Bytes::from_static(br#"{"hello":"world"}"#),
                total_bytes: 17,
                truncated: false,
                content_type: Some("application/json".to_owned()),
                content_encoding: None,
            },
            response_status: Some(200),
            response_reason: Some("OK".to_owned()),
            response_headers: vec![
                ("content-type".to_owned(), "application/json".to_owned()),
                ("content-encoding".to_owned(), "gzip".to_owned()),
                (
                    "set-cookie".to_owned(),
                    "sid=secret-cookie-val; Path=/; HttpOnly; Secure".to_owned(),
                ),
                ("x-keep".to_owned(), "visible".to_owned()),
            ],
            response_body: CapturedBody {
                data: Bytes::from(gz_bytes.clone()),
                total_bytes: gz_bytes.len() as u64,
                truncated: false,
                content_type: Some("application/json".to_owned()),
                content_encoding: Some("gzip".to_owned()),
            },
            status: CaptureStatus::Completed,
            ..CaptureEntry::default()
        };

        let binary_entry = CaptureEntry {
            id: 2,
            method: "GET".to_owned(),
            original_url: "https://cdn.example.com/pixel.png".to_owned(),
            effective_url: "https://cdn.example.com/pixel.png".to_owned(),
            response_status: Some(200),
            response_reason: Some("OK".to_owned()),
            response_body: CapturedBody {
                data: Bytes::from_static(&[0x89, 0x50, 0x4E, 0x47]),
                total_bytes: 4,
                truncated: false,
                content_type: Some("image/png".to_owned()),
                content_encoding: None,
            },
            status: CaptureStatus::Completed,
            ..CaptureEntry::default()
        };

        let opts = HarExportOptions {
            redact: true,
            extra_redact_headers: vec!["x-api-token".to_owned()],
            creator_version: "1.19.35".to_owned(),
            ..HarExportOptions::default()
        };
        let har = export_har(&[text_entry, binary_entry], &opts);
        let serialized = serde_json::to_string(&har).unwrap();

        // Standard HAR 1.2 envelope.
        assert_eq!(har["log"]["version"], "1.2");
        assert_eq!(har["log"]["creator"]["name"], "Mahoro");
        assert_eq!(har["log"]["creator"]["version"], "1.19.35");

        let e0 = &har["log"]["entries"][0];
        assert_eq!(e0["request"]["httpVersion"], "HTTP/2.0");
        assert_eq!(e0["request"]["queryString"][0]["name"], "lang");
        assert_eq!(e0["request"]["queryString"][0]["value"], "en");
        assert_eq!(e0["request"]["postData"]["text"], r#"{"hello":"world"}"#);
        assert_eq!(
            e0["response"]["content"]["text"],
            r#"{"user":"alice","ok":true}"#
        );
        assert!(e0["response"]["content"].get("encoding").is_none());
        assert_eq!(e0["serverIPAddress"], "127.0.0.1");

        // All sensitive values are scrubbed across both headers and parsed cookies arrays.
        for secret in [
            "top-secret",
            "c2VjcmV0",
            "abc123",
            "custom-secret",
            "secret-cookie-val",
        ] {
            assert!(
                !serialized.contains(secret),
                "sensitive secret {secret:?} leaked into redacted HAR"
            );
        }
        assert_eq!(e0["request"]["cookies"][0]["name"], "session");
        assert_eq!(e0["request"]["cookies"][0]["value"], REDACTED_VALUE);
        assert_eq!(e0["response"]["cookies"][0]["name"], "sid");
        assert_eq!(e0["response"]["cookies"][0]["value"], REDACTED_VALUE);
        assert_eq!(e0["response"]["cookies"][0]["httpOnly"], true);
        assert_eq!(e0["response"]["cookies"][0]["secure"], true);

        // Non-sensitive headers stay intact.
        assert!(serialized.contains("req-42"));
        assert!(serialized.contains("visible"));

        // Binary payload emits base64 encoding.
        let e1 = &har["log"]["entries"][1];
        assert_eq!(e1["response"]["content"]["encoding"], "base64");
        assert_eq!(
            base64::engine::general_purpose::STANDARD
                .decode(e1["response"]["content"]["text"].as_str().unwrap())
                .unwrap(),
            vec![0x89, 0x50, 0x4E, 0x47]
        );
    }
}
