//! Xray share links embed the extended XHTTP settings as a JSON query value.

use super::{Definition, DynValue, text};

fn map<'a>(source: &'a Definition, key: &str) -> Option<&'a Definition> {
    match source.get(key) {
        Some(DynValue::Map(fields)) if !fields.is_empty() => Some(fields),
        _ => None,
    }
}

fn string<'a>(source: &'a Definition, key: &str) -> Option<&'a str> {
    match source.get(key) {
        Some(DynValue::String(value)) if !value.is_empty() => Some(value),
        _ => None,
    }
}

// The JSON decoder in the pinned converter reads each number as float64.
fn integer(source: &Definition, key: &str) -> Option<i64> {
    let value = match source.get(key)? {
        DynValue::Int(value) => *value as f64,
        DynValue::Uint(value) => *value as f64,
        DynValue::Float(value) => *value,
        _ => return None,
    };
    Some(if value >= -(i64::MIN as f64) {
        i64::MIN
    } else {
        value as i64
    })
}

fn strings(source: &Definition, dest: &mut Definition, keys: &[(&str, &str)]) {
    for &(key, target) in keys {
        if let Some(value) = string(source, key) {
            dest.insert(target.to_owned(), text(value));
        }
    }
}

fn range(source: &Definition, dest: &mut Definition, key: &str, target: &str) {
    if let Some(value) = string(source, key) {
        dest.insert(target.to_owned(), text(value));
    } else if let Some(value) = integer(source, key) {
        dest.insert(target.to_owned(), DynValue::String(value.to_string()));
    }
}

fn reuse_settings(extra: &Definition, dest: &mut Definition) {
    let Some(xmux) = map(extra, "xmux") else {
        return;
    };
    let mut options = Definition::new();
    for (key, target) in [
        ("maxConnections", "max-connections"),
        ("maxConcurrency", "max-concurrency"),
        ("cMaxReuseTimes", "c-max-reuse-times"),
        ("hMaxRequestTimes", "h-max-request-times"),
        ("hMaxReusableSecs", "h-max-reusable-secs"),
    ] {
        range(xmux, &mut options, key, target);
    }
    if let Some(value) = integer(xmux, "hKeepAlivePeriod") {
        options.insert("h-keep-alive-period".into(), DynValue::Int(value));
    }
    if !options.is_empty() {
        dest.insert("reuse-settings".into(), DynValue::Map(options));
    }
}

fn download_settings(input: &Definition) -> Definition {
    let mut output = Definition::new();
    strings(input, &mut output, &[("address", "server")]);
    if let Some(port) = integer(input, "port") {
        output.insert("port".into(), DynValue::Int(port));
    }
    let security = string(input, "security").unwrap_or_default();
    if security.eq_ignore_ascii_case("tls") || security.eq_ignore_ascii_case("reality") {
        output.insert("tls".into(), DynValue::Bool(true));
        if let Some(tls) = map(input, "tlsSettings") {
            strings(
                tls,
                &mut output,
                &[
                    ("serverName", "servername"),
                    ("fingerprint", "client-fingerprint"),
                ],
            );
            if let Some(DynValue::Seq(protocols)) = tls.get("alpn") {
                let protocols: Vec<_> = protocols
                    .iter()
                    .filter(|p| matches!(p, DynValue::String(_)))
                    .cloned()
                    .collect();
                if !protocols.is_empty() {
                    output.insert("alpn".into(), DynValue::Seq(protocols));
                }
            }
            if tls.get("allowInsecure") == Some(&DynValue::Bool(true)) {
                output.insert("skip-cert-verify".into(), DynValue::Bool(true));
            }
        }
        if security.eq_ignore_ascii_case("reality")
            && let Some(reality) = map(input, "realitySettings")
        {
            let mut options = Definition::new();
            strings(
                reality,
                &mut options,
                &[("publicKey", "public-key"), ("shortId", "short-id")],
            );
            if !options.is_empty() {
                output.insert("reality-opts".into(), DynValue::Map(options));
            }
        }
    }
    if let Some(xhttp) = map(input, "xhttpSettings") {
        strings(xhttp, &mut output, &[("path", "path"), ("host", "host")]);
        if let Some(headers) = map(xhttp, "headers") {
            output.insert("headers".into(), DynValue::Map(headers.clone()));
        }
        if let Some(extra) = map(xhttp, "extra") {
            reuse_settings(extra, &mut output);
        }
    }
    output
}

pub(super) fn apply_extra(json: &str, options: &mut Definition) {
    let Ok(extra) = serde_json::from_str::<Definition>(json) else {
        return;
    };
    if let Some(headers) = map(&extra, "headers") {
        options.insert("headers".into(), DynValue::Map(headers.clone()));
    }
    if extra.get("noGRPCHeader") == Some(&DynValue::Bool(true)) {
        options.insert("no-grpc-header".into(), DynValue::Bool(true));
    }
    if let Some(DynValue::Bool(enabled)) = extra.get("xPaddingObfsMode") {
        options.insert("x-padding-obfs-mode".into(), DynValue::Bool(*enabled));
    }
    // The sessionID forms take precedence over the older short aliases.
    strings(
        &extra,
        options,
        &[
            ("xPaddingBytes", "x-padding-bytes"),
            ("xPaddingKey", "x-padding-key"),
            ("xPaddingHeader", "x-padding-header"),
            ("xPaddingPlacement", "x-padding-placement"),
            ("xPaddingMethod", "x-padding-method"),
            ("uplinkHTTPMethod", "uplink-http-method"),
            ("sessionPlacement", "session-placement"),
            ("sessionIDPlacement", "session-placement"),
            ("sessionKey", "session-key"),
            ("sessionIDKey", "session-key"),
            ("sessionIDTable", "session-table"),
            ("seqPlacement", "seq-placement"),
            ("seqKey", "seq-key"),
            ("uplinkDataPlacement", "uplink-data-placement"),
            ("uplinkDataKey", "uplink-data-key"),
        ],
    );
    range(&extra, options, "sessionIDLength", "session-length");
    for (key, target) in [
        ("uplinkChunkSize", "uplink-chunk-size"),
        ("scMaxEachPostBytes", "sc-max-each-post-bytes"),
        ("scMinPostsIntervalMs", "sc-min-posts-interval-ms"),
    ] {
        if let Some(value) = integer(&extra, key) {
            options.insert(target.into(), DynValue::Int(value));
        }
    }
    reuse_settings(&extra, options);
    if let Some(input) = map(&extra, "downloadSettings") {
        let download = download_settings(input);
        if !download.is_empty() {
            options.insert("download-settings".into(), DynValue::Map(download));
        }
    }
}
