use std::sync::Arc;

use axum::extract::Request;
use axum::http::{Method, StatusCode, header};
use axum::response::{IntoResponse, Response};
use base64::engine::general_purpose::{GeneralPurpose, NO_PAD};
use base64::{DecodeError, Engine, alphabet};
use futures_util::StreamExt;
use mahoro_dns::server::relay_dns_packet;
use url::form_urlencoded;

use crate::{Controller, plain_not_found};

const DNS_MEDIA_TYPE: &str = "application/dns-message";
const MAX_DNS_MESSAGE: usize = u16::MAX as usize;

#[derive(Clone)]
pub(crate) struct Mount(Option<Arc<str>>);

impl Mount {
    pub(crate) fn new(path: &str) -> Self {
        Self(path.starts_with('/').then(|| Arc::from(path)))
    }

    pub(crate) fn matches(&self, path: &str) -> bool {
        self.0.as_deref().is_some_and(|mount| {
            path.strip_prefix(mount).is_some_and(|rest| {
                mount.ends_with('/') || rest.is_empty() || rest.starts_with('/')
            })
        })
    }

    pub(crate) async fn handle(self, state: Controller, request: Request) -> Response {
        if !self.matches(request.uri().path()) {
            return plain_not_found();
        }
        let current = state.runtime.current();
        if !current.raw.dns.enable {
            return server_error("DNS section is disabled");
        }
        let wire = match *request.method() {
            Method::GET => decode_get(request.uri().query().unwrap_or_default()),
            Method::POST => {
                if !request
                    .headers()
                    .get(header::CONTENT_TYPE)
                    .is_some_and(|value| value == DNS_MEDIA_TYPE)
                {
                    return server_error("invalid content-type");
                }
                read_post(request).await
            }
            _ => return (StatusCode::METHOD_NOT_ALLOWED, "method not allowed").into_response(),
        };
        let wire = match wire {
            Ok(wire) => wire,
            Err(error) => return server_error(error),
        };
        match relay_dns_packet(current.tunnel.resolver(), &wire).await {
            Ok(response) => ([(header::CONTENT_TYPE, DNS_MEDIA_TYPE)], response).into_response(),
            Err(error) => server_error(error),
        }
    }
}

fn server_error(error: impl Into<String>) -> Response {
    (StatusCode::INTERNAL_SERVER_ERROR, error.into()).into_response()
}

fn decode_get(query: &str) -> Result<Vec<u8>, String> {
    // Like net/url, ignore malformed pairs and use the first valid value for dns.
    let value = query
        .split('&')
        .filter(|pair| {
            !pair.contains(';')
                && pair.split('%').skip(1).all(|escape| {
                    escape
                        .as_bytes()
                        .get(..2)
                        .is_some_and(|digits| digits.iter().all(u8::is_ascii_hexdigit))
                })
        })
        .flat_map(|pair| form_urlencoded::parse(pair.as_bytes()))
        .find(|(key, _)| key == "dns")
        .map(|(_, value)| value)
        .unwrap_or_default();
    let engine = GeneralPurpose::new(
        &alphabet::URL_SAFE,
        NO_PAD.with_decode_allow_trailing_bits(true),
    );
    let encoded = value.replace(['\r', '\n'], "");
    engine.decode(&encoded).map_err(|error| {
        let index = match error {
            DecodeError::InvalidByte(offset, _) | DecodeError::InvalidLastSymbol { offset, .. } => {
                offset
            }
            DecodeError::InvalidLength(_) => encoded.len() / 4 * 4,
            DecodeError::InvalidPadding => encoded.find('=').unwrap_or(encoded.len() / 4 * 4),
        };
        let offset = value
            .bytes()
            .enumerate()
            .filter(|(_, byte)| !matches!(byte, b'\r' | b'\n'))
            .nth(index)
            .map_or(value.len(), |(offset, _)| offset);
        format!("illegal base64 data at input byte {offset}")
    })
}

async fn read_post(request: Request) -> Result<Vec<u8>, String> {
    let mut stream = request.into_body().into_data_stream();
    let mut wire = Vec::new();
    while wire.len() < MAX_DNS_MESSAGE {
        let Some(chunk) = stream.next().await else {
            break;
        };
        let chunk = chunk.map_err(|error| error.to_string())?;
        wire.extend_from_slice(&chunk[..chunk.len().min(MAX_DNS_MESSAGE - wire.len())]);
    }
    Ok(wire)
}
