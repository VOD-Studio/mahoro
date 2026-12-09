use std::fmt::Write as _;
use std::str::FromStr;

use axum::Json;
use axum::extract::{Query, State};
use axum::http::StatusCode;
use hickory_proto::op::{Message, Query as DnsQuestion};
use hickory_proto::rr::{Name, RData, Record, RecordType};
use serde_json::{Value, json};

use crate::{ApiError, Controller};

// Hickory preserves these record types and their RDATA as opaque wire data.
const NINFO: RecordType = RecordType::Unknown(56);
const SPF: RecordType = RecordType::Unknown(99);
const UINFO: RecordType = RecordType::Unknown(100);
const AVC: RecordType = RecordType::Unknown(258);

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
        "NINFO" => NINFO,
        "SPF" => SPF,
        "UINFO" => UINFO,
        "AVC" => AVC,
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
        "TTL": record.ttl, "data": record_data(&record.data)})
}

fn record_data(data: &RData) -> String {
    match data {
        RData::TXT(txt) => format_text_fields(txt.txt_data.iter().map(AsRef::as_ref)),
        RData::HINFO(info) => format_text_fields([info.cpu.as_ref(), info.os.as_ref()]),
        RData::NAPTR(naptr) => {
            let fields = format_text_fields([
                naptr.flags.as_ref(),
                naptr.services.as_ref(),
                naptr.regexp.as_ref(),
            ]);
            format!(
                "{} {} {fields} {}",
                naptr.order, naptr.preference, naptr.replacement
            )
        }
        RData::Unknown {
            code: code @ (NINFO | SPF | UINFO | AVC),
            rdata,
        } => format_wire_text(&rdata.anything, *code == UINFO).unwrap_or_else(|| data.to_string()),
        _ => data.to_string(),
    }
}

fn format_wire_text(mut wire: &[u8], single: bool) -> Option<String> {
    let mut fields = Vec::new();
    while let Some((&length, rest)) = wire.split_first() {
        let (field, remaining) = rest.split_at_checked(usize::from(length))?;
        fields.push(field);
        wire = remaining;
    }
    if single && fields.len() != 1 {
        return None;
    }
    Some(format_text_fields(fields))
}

fn format_text_fields<'a>(fields: impl IntoIterator<Item = &'a [u8]>) -> String {
    let mut text = String::new();
    for bytes in fields {
        if !text.is_empty() {
            text.push(' ');
        }
        text.push('"');
        for &byte in bytes {
            match byte {
                b'"' | b'\\' => {
                    text.push('\\');
                    text.push(char::from(byte));
                }
                b' '..=b'~' => text.push(char::from(byte)),
                _ => {
                    let _ = write!(text, "\\{byte:03}");
                }
            }
        }
        text.push('"');
    }
    text
}

pub async fn flush_fakeip(State(state): State<Controller>) -> Result<StatusCode, ApiError> {
    let resolver = state.tunnel().resolver().clone();
    tokio::task::spawn_blocking(move || resolver.flush_fakeip())
        .await
        .map_err(|err| ApiError::new(StatusCode::INTERNAL_SERVER_ERROR, err.to_string()))?
        .map_err(|err| ApiError::new(StatusCode::BAD_REQUEST, err.to_string()))?;
    Ok(StatusCode::NO_CONTENT)
}

pub async fn flush_dns(State(state): State<Controller>) -> StatusCode {
    state.tunnel().resolver().flush_cache();
    StatusCode::NO_CONTENT
}
