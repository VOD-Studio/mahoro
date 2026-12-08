use std::str::FromStr;

use axum::Json;
use axum::extract::{Query, State};
use axum::http::StatusCode;
use hickory_proto::op::{Message, Query as DnsQuestion};
use hickory_proto::rr::{Name, Record, RecordType};
use serde_json::{Value, json};

use crate::{ApiError, Controller};

pub async fn query(
    State(state): State<Controller>,
    Query(params): Query<Vec<(String, String)>>,
) -> Result<Json<Value>, ApiError> {
    let config = state.runtime.current();
    if !config.raw.dns.enable {
        return Err(ApiError::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            "DNS section is disabled",
        ));
    }
    let param = |key: &str| {
        params
            .iter()
            .find(|(name, _)| name == key)
            .map(|(_, v)| v.as_str())
            .unwrap_or_default()
    };
    let record_type = match param("type") {
        "" => RecordType::A,
        value => RecordType::from_str(value)
            .ok()
            .filter(|t| t.to_string() == value)
            .ok_or_else(|| ApiError::new(StatusCode::BAD_REQUEST, "invalid query type"))?,
    };
    let name = param("name");
    let mut name = Name::from_ascii(if name.is_empty() { "." } else { name })
        .map_err(|err| ApiError::new(StatusCode::INTERNAL_SERVER_ERROR, err.to_string()))?;
    name.set_fqdn(true);
    let mut req = Message::query();
    req.metadata.recursion_desired = true;
    req.add_query(DnsQuestion::query(name, record_type));
    let resp = config
        .tunnel
        .resolver()
        .exchange_upstream(&req)
        .await
        .map_err(|err| ApiError::new(StatusCode::INTERNAL_SERVER_ERROR, err.to_string()))?;
    let mut result = json!({
        "Status": u16::from(resp.metadata.response_code),
        "Question": resp.queries.iter().map(|q| json!({
            "Name": q.name().to_utf8(), "Qtype": u16::from(q.query_type()),
            "Qclass": u16::from(q.query_class()),
        })).collect::<Vec<_>>(),
        "TC": resp.metadata.truncation,
        "RD": resp.metadata.recursion_desired,
        "RA": resp.metadata.recursion_available,
        "AD": resp.metadata.authentic_data,
        "CD": resp.metadata.checking_disabled,
    });
    for (key, records) in [
        ("Answer", &resp.answers),
        ("Authority", &resp.authorities),
        ("Additional", &resp.additionals),
    ] {
        if !records.is_empty() {
            result[key] = json!(records.iter().map(record_json).collect::<Vec<_>>());
        }
    }
    Ok(Json(result))
}

fn record_json(record: &Record) -> Value {
    json!({"name": record.name.to_utf8(), "type": u16::from(record.record_type()),
        "TTL": record.ttl, "data": record.data.to_string()})
}

pub async fn flush_fakeip(State(state): State<Controller>) -> Result<StatusCode, ApiError> {
    let tunnel = state.tunnel();
    if let Some(cache) = tunnel.cache() {
        cache
            .fakeip_v4()
            .flush()
            .and_then(|()| cache.fakeip_v6().flush())
            .map_err(|err| ApiError::new(StatusCode::BAD_REQUEST, err.to_string()))?;
    }
    tunnel.resolver().flush_fakeip();
    Ok(StatusCode::NO_CONTENT)
}

pub async fn flush_dns(State(state): State<Controller>) -> StatusCode {
    state.tunnel().resolver().flush_cache();
    StatusCode::NO_CONTENT
}
