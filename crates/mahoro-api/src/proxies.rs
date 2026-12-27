use std::collections::BTreeMap;
use std::ops::RangeInclusive;
use std::sync::Arc;
use std::time::Duration;

use axum::Json;
use axum::body::Bytes;
use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use futures_util::stream::{FuturesUnordered, StreamExt};
use mahoro_common::structure::{DynValue, StructureDecoder};
use mahoro_core::config::RawConfig;
use mahoro_outbound::adapter::{ProxyAdapter, ProxyType, url_test_delay_expected};
use mahoro_outbound::provider::parse_expected_status;
use serde::Deserialize;
use serde_json::{Value, json};

use crate::{ApiError, Controller, RunningConfig, decode};

const DEFAULT_TEST_URL: &str = "https://www.gstatic.com/generate_204";

fn find(config: &RunningConfig, name: &str) -> Result<Arc<dyn ProxyAdapter>, ApiError> {
    config
        .tunnel
        .get_proxy(name)
        .ok_or_else(ApiError::not_found)
}

pub async fn reject_method(
    State(state): State<Controller>,
    Path(name): Path<String>,
) -> Result<StatusCode, ApiError> {
    find(&state.runtime.current(), &name)?;
    Ok(StatusCode::METHOD_NOT_ALLOWED)
}

pub(crate) fn proxy_json(config: &RawConfig, proxy: &dyn ProxyAdapter) -> Result<Value, ApiError> {
    let info = proxy.info();
    let group = info.all.is_some();
    let definition = if group {
        &config.proxy_groups
    } else {
        &config.proxies
    };
    let definition = proxy.definition().or_else(|| {
        definition.iter().find(
            |def| matches!(def.get("name"), Some(DynValue::String(name)) if name == &info.name),
        )
    });
    let string = |key: &str| -> &str {
        match definition.and_then(|d| d.get(key)) {
            Some(DynValue::String(value)) => value,
            _ => "",
        }
    };
    let flag = |key: &str| {
        matches!(
            definition.and_then(|d| d.get(key)),
            Some(DynValue::Bool(true))
        )
    };
    let extra = proxy
        .delay_store()
        .map(|store| store.url_history())
        .unwrap_or_default();
    let history_error = |error| ApiError::timestamp(error).with_marshaler("*adapter.Proxy");
    let extra = serde_json::to_value(extra).map_err(history_error)?;
    let history = serde_json::to_value(proxy.delay_history()).map_err(history_error)?;
    let alive = proxy.delay_store().is_none_or(|store| store.alive());
    let uot = info.uot
        || (info.proxy_type == ProxyType::Shadowsocks && flag("udp-over-tcp"))
        || matches!(
            info.proxy_type,
            ProxyType::Snell
                | ProxyType::Sudoku
                | ProxyType::Trojan
                | ProxyType::Vless
                | ProxyType::Vmess
                | ProxyType::AnyTls
        );
    let xudp = match info.proxy_type {
        ProxyType::Vless => {
            !matches!(string("packet-encoding"), "packet" | "packetaddr")
                && (flag("xudp") || !flag("packet-addr"))
        }
        ProxyType::Vmess => flag("xudp") || string("packet-encoding") == "xudp",
        _ => info.xudp,
    };
    let outbound_options = definition
        .filter(|_| !group)
        .map(StructureDecoder::new_proxy_or_inbound);
    let interface = outbound_options
        .as_ref()
        .and_then(|decoder| decoder.get_string_opt("interface-name").ok().flatten())
        .unwrap_or_default();
    let routing_mark = outbound_options
        .as_ref()
        .and_then(|decoder| decoder.get_i64_opt("routing-mark").ok().flatten())
        .unwrap_or_default();
    let dialer_proxy = if group || matches!(info.proxy_type, ProxyType::Direct | ProxyType::Dns) {
        ""
    } else {
        string("dialer-proxy")
    };
    let mut result = json!({
        "type": info.proxy_type, "name": info.name, "udp": info.udp,
        "uot": uot, "xudp": xudp, "tfo": info.tfo, "mptcp": info.mptcp,
        "smux": info.smux, "interface": interface, "routing-mark": routing_mark,
        "provider-name": proxy.provider_name(),
        "dialer-proxy": dialer_proxy,
        "alive": alive,
        "history": history, "extra": extra,
    });
    if let Some(all) = info.all {
        result["all"] = json!(all);
        if info.proxy_type != ProxyType::LoadBalance {
            result["now"] = json!(info.now);
        }
        let url = proxy
            .test_url()
            .filter(|url| !url.is_empty())
            .unwrap_or_else(|| string("url"));
        result["testUrl"] = json!(if info.proxy_type == ProxyType::Selector {
            if url == DEFAULT_TEST_URL { "" } else { url }
        } else if url.is_empty() {
            DEFAULT_TEST_URL
        } else {
            url
        });
        result["hidden"] = json!(info.hidden);
        result["icon"] = json!(info.icon);
        let group_config = definition.map(StructureDecoder::new_weak);
        let fallback = group_config
            .as_ref()
            .and_then(|decoder| decoder.get_string_opt("empty-fallback").ok().flatten())
            .filter(|fallback| !fallback.is_empty());
        result["emptyFallback"] = json!(fallback.as_deref().unwrap_or("COMPATIBLE"));
        if info.proxy_type != ProxyType::Selector {
            let status = group_config
                .as_ref()
                .and_then(|decoder| decoder.get_string_opt("expected-status").ok().flatten());
            let status = status
                .as_deref()
                .map(str::trim)
                .filter(|status| !status.is_empty());
            result["expectedStatus"] = json!(status.unwrap_or("*"));
        }
        if let Some(fixed) = proxy.fixed() {
            result["fixed"] = json!(fixed);
        }
    } else {
        result["id"] = if matches!(info.proxy_type, ProxyType::Pass | ProxyType::PassRule) {
            json!("00000000-0000-0000-0000-000000000000")
        } else {
            json!(proxy.id().to_string())
        };
    }
    Ok(result)
}

pub async fn list(State(state): State<Controller>) -> Result<Json<Value>, ApiError> {
    let config = state.runtime.current();
    let proxies = config
        .tunnel
        .proxies_snapshot()
        .into_iter()
        .map(|(name, proxy)| Ok((name, proxy_json(&config.raw, &*proxy)?)))
        .collect::<Result<BTreeMap<_, _>, ApiError>>()?;
    Ok(Json(json!({"proxies": proxies})))
}

pub async fn groups(State(state): State<Controller>) -> Result<Json<Value>, ApiError> {
    let config = state.runtime.current();
    let groups = config
        .tunnel
        .proxies_snapshot()
        .into_values()
        .filter(|proxy| proxy.members().is_some())
        .map(|proxy| proxy_json(&config.raw, &*proxy))
        .collect::<Result<Vec<_>, _>>()?;
    Ok(Json(
        json!({"proxies": (!groups.is_empty()).then_some(groups)}),
    ))
}

pub async fn get(
    State(state): State<Controller>,
    Path(name): Path<String>,
) -> Result<Json<Value>, ApiError> {
    let config = state.runtime.current();
    let proxy = find(&config, &name)?;
    Ok(Json(proxy_json(&config.raw, &*proxy)?))
}

pub async fn group(
    State(state): State<Controller>,
    Path(name): Path<String>,
) -> Result<Json<Value>, ApiError> {
    let config = state.runtime.current();
    let proxy = find(&config, &name)?;
    proxy.all().ok_or_else(ApiError::not_found)?;
    Ok(Json(proxy_json(&config.raw, &*proxy)?))
}

#[derive(Deserialize, Default)]
#[serde(default)]
pub struct Selection {
    name: Option<String>,
}

pub async fn select(
    State(state): State<Controller>,
    Path(name): Path<String>,
    body: Bytes,
) -> Result<StatusCode, ApiError> {
    let config = state.runtime.current();
    let proxy = find(&config, &name)?;
    let request: Option<Selection> = decode(&body)?;
    if !matches!(
        proxy.proxy_type(),
        ProxyType::Selector | ProxyType::UrlTest | ProxyType::Fallback | ProxyType::Smart
    ) {
        return Err(ApiError::new(StatusCode::BAD_REQUEST, "Must be a Selector"));
    }
    let selection = request.and_then(|r| r.name).unwrap_or_default();
    if selection.is_empty()
        || config
            .tunnel
            .select_proxy_manually(&name, &selection)
            .await
            .is_err()
    {
        return Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            "Selector update error: proxy not exist",
        ));
    }
    Ok(StatusCode::NO_CONTENT)
}

pub async fn unfix(
    State(state): State<Controller>,
    Path(name): Path<String>,
) -> Result<StatusCode, ApiError> {
    let config = state.runtime.current();
    let proxy = find(&config, &name)?;
    if !matches!(
        proxy.proxy_type(),
        ProxyType::UrlTest | ProxyType::Fallback | ProxyType::Smart
    ) {
        return Err(ApiError::bad_request());
    }
    config
        .tunnel
        .select_proxy(&name, "")
        .map_err(|_| ApiError::bad_request())?;
    Ok(StatusCode::NO_CONTENT)
}

struct DelayParams<'a> {
    url: &'a str,
    timeout: Duration,
    expected: Vec<RangeInclusive<u16>>,
}

fn delay_params(params: &[(String, String)], group: bool) -> Result<DelayParams<'_>, ApiError> {
    let param = |key| {
        params
            .iter()
            .find(|(name, _)| name == key)
            .map(|(_, v)| v.as_str())
            .unwrap_or_default()
    };
    let timeout = param("timeout")
        .parse::<i32>()
        .ok()
        .filter(|ms| group || i16::try_from(*ms).is_ok())
        .ok_or_else(ApiError::bad_request)?;
    let expected = param("expected").trim();
    let ranges = parse_expected_status(expected).map_err(|_| ApiError::bad_request())?;
    Ok(DelayParams {
        url: param("url"),
        timeout: Duration::from_millis(timeout.max(0) as u64),
        expected: ranges,
    })
}

pub async fn delay(
    State(state): State<Controller>,
    Path(name): Path<String>,
    Query(query): Query<Vec<(String, String)>>,
) -> Result<Json<Value>, ApiError> {
    let config = state.runtime.current();
    let proxy = find(&config, &name)?;
    proxy_delay(&config, &*proxy, &query).await
}

pub(crate) async fn proxy_delay(
    config: &RunningConfig,
    proxy: &dyn ProxyAdapter,
    query: &[(String, String)],
) -> Result<Json<Value>, ApiError> {
    let p = delay_params(query, false)?;
    let deadline = tokio::time::Instant::now() + p.timeout;
    let result = url_test_delay_expected(
        proxy,
        &config.tunnel.dial_context(),
        p.url,
        p.timeout,
        &p.expected,
    )
    .await;
    if tokio::time::Instant::now() >= deadline {
        return Err(ApiError::new(StatusCode::GATEWAY_TIMEOUT, "Timeout"));
    }
    let delay = result.map_err(|error| {
        if error.kind() == std::io::ErrorKind::TimedOut {
            ApiError::new(StatusCode::GATEWAY_TIMEOUT, "Timeout")
        } else {
            ApiError::new(
                StatusCode::SERVICE_UNAVAILABLE,
                "An error occurred in the delay test",
            )
        }
    })?;
    Ok(Json(json!({"delay": delay})))
}

pub async fn group_delay(
    State(state): State<Controller>,
    Path(name): Path<String>,
    Query(query): Query<Vec<(String, String)>>,
) -> Result<Json<Value>, ApiError> {
    let config = state.runtime.current();
    let proxy = find(&config, &name)?;
    let members = proxy.members().ok_or_else(ApiError::not_found)?;
    let p = delay_params(&query, true)?;
    let keep_fixed = query
        .iter()
        .find(|(key, _)| key == "keep-fixed")
        .is_some_and(|(_, value)| value == "true");
    if !keep_fixed
        && matches!(
            proxy.proxy_type(),
            ProxyType::UrlTest | ProxyType::Fallback | ProxyType::Smart
        )
    {
        let _ = config.tunnel.select_proxy(&name, "");
    }
    let url = if matches!(proxy.proxy_type(), ProxyType::UrlTest | ProxyType::Smart) {
        proxy.test_url().unwrap_or(p.url)
    } else {
        p.url
    };
    let context = config.tunnel.dial_context();
    // 请求退出时同步丢弃在途测速，不给已取消的成员补记失败。
    let mut tasks = members
        .iter()
        .map(|member| async {
            let delay = url_test_delay_expected(&**member, &context, url, p.timeout, &p.expected)
                .await
                .ok()?;
            Some((member.name(), delay))
        })
        .collect::<FuturesUnordered<_>>();
    let mut results = BTreeMap::new();
    while let Some(result) = tasks.next().await {
        if let Some((name, delay)) = result {
            results.insert(name, delay);
        }
    }
    if results.is_empty() {
        return Err(ApiError::new(
            StatusCode::GATEWAY_TIMEOUT,
            "get delay: all proxies timeout",
        ));
    }
    Ok(Json(json!(results)))
}

#[cfg(all(test, feature = "embed"))]
#[tokio::test]
async fn proxy_json_keeps_node_metadata_without_exposing_authentication() {
    use mahoro_core::config::parse_and_validate;
    use mahoro_core::stats::ConnectionManager;
    use mahoro_core::tunnel::Tunnel;

    let config = parse_and_validate(
         br#"
 proxies:
   - {name: endpoint, type: socks5, server: 127.0.0.1, port: 1080, username: client, password: direct-marker}
 proxy-providers:
   local:
     type: inline
     override: {routing-mark: 41, dialer-proxy: DIRECT}
     payload:
       - {name: endpoint, type: socks5, server: 127.0.0.1, port: 2080, username: client, password: provider-marker, interface_name: lo}
 "#,
     )
     .unwrap();
    let tunnel = Tunnel::from_validated_config(&config, None, ConnectionManager::new()).unwrap();
    let direct = tunnel.get_proxy("endpoint").unwrap();
    let snapshot = tunnel.proxy_providers()["local"].snapshot();
    let provider = &snapshot.proxies[0];
    let render = |proxy: &dyn ProxyAdapter| {
        let value = proxy_json(&config.raw, proxy).unwrap();
        assert_eq!(value["id"], proxy.id().to_string());
        let payload = value.to_string();
        assert!(
            !payload.contains("marker")
                && !payload.contains("password")
                && !payload.contains("username")
        );
        value
    };
    assert_eq!(render(&*direct)["routing-mark"], 0);
    let metadata = render(&**provider);
    assert_eq!(metadata["provider-name"], "local");
    assert_eq!(metadata["interface"], "lo");
    assert_eq!(metadata["routing-mark"], 41);
    assert_eq!(metadata["dialer-proxy"], "DIRECT");
}
