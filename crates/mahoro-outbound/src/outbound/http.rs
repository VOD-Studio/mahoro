//! HTTP CONNECT outbound adapter.

use std::io;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_STD;
use indexmap::IndexMap;
use mahoro_common::metadata::Metadata;
use mahoro_common::structure::{DynValue, StructureDecoder};
use mahoro_tls::client::TlsClientOptions;
use mahoro_transport::http_connect::read_response as read_connect_response;
use tokio::io::{AsyncWriteExt, BufReader};

use super::{StreamNetwork, StreamTls, dial_server_stream};
use crate::adapter::{
    BoxFuture, BoxedStream, DelayHistory, DelayStore, DialContext, ProxyAdapter, ProxyType,
    with_remote_ip,
};

#[derive(Debug)]
pub struct HttpAdapter {
    name: String,
    server: String,
    port: u16,
    username: Option<String>,
    password: Option<String>,
    tls: Option<TlsClientOptions>,
    headers: Vec<(String, String)>,
    delays: DelayStore,
}

impl HttpAdapter {
    #[must_use]
    pub fn new(
        name: String,
        server: String,
        port: u16,
        username: Option<String>,
        password: Option<String>,
        tls: Option<TlsClientOptions>,
        headers: Vec<(String, String)>,
    ) -> Self {
        Self {
            name,
            server,
            port,
            username,
            password,
            tls,
            headers,
            delays: DelayStore::new(),
        }
    }

    /// Checks the configured HTTP CONNECT header map during configuration validation.
    pub fn validate_headers(config: &StructureDecoder<'_>) -> Result<(), String> {
        parse_http_connect_headers(config).map(|_| ())
    }

    fn connect_request(&self, authority: &str) -> io::Result<String> {
        let mut headers = IndexMap::from([
            ("Host", authority),
            ("User-Agent", "Go-http-client/1.1"),
            ("Proxy-Connection", "Keep-Alive"),
        ]);
        for (name, value) in &self.headers {
            http::HeaderName::from_bytes(name.as_bytes()).map_err(|_| {
                io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!("invalid HTTP outbound header name {name:?}"),
                )
            })?;
            http::HeaderValue::from_bytes(value.as_bytes()).map_err(|_| {
                io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!("invalid HTTP outbound header value for {name:?}"),
                )
            })?;
            headers.insert(name.as_str(), value.as_str());
        }
        let authorization = self
            .username
            .as_deref()
            .zip(self.password.as_deref())
            .filter(|(user, password)| !user.is_empty() && !password.is_empty())
            .map(|(user, password)| {
                let credentials = BASE64_STD.encode(format!("{user}:{password}"));
                format!("Basic {credentials}")
            });
        if let Some(authorization) = authorization.as_deref() {
            headers.insert("Proxy-Authorization", authorization);
        }

        let mut request = format!("CONNECT {authority} HTTP/1.1\r\n");
        for (name, value) in headers {
            request.push_str(name);
            request.push_str(": ");
            request.push_str(value);
            request.push_str("\r\n");
        }
        request.push_str("\r\n");
        Ok(request)
    }
}

pub(super) fn parse_http_connect_headers(
    config: &StructureDecoder<'_>,
) -> Result<Vec<(String, String)>, String> {
    let headers = match config.get("headers") {
        None | Some(DynValue::Null) => return Ok(Vec::new()),
        Some(DynValue::Map(headers)) => headers,
        Some(value) => {
            let kind = match value {
                DynValue::Seq(_) => "slice",
                _ => http_header_value_type(value),
            };
            return Err(format!("'headers' expected a map, got '{kind}'"));
        }
    };
    let decoded = StructureDecoder::new_weak(headers);
    headers
        .iter()
        .map(|(name, raw)| {
            if matches!(raw, DynValue::Null) {
                return Err(format!("filed headers[{name}] invalid"));
            }
            let value = decoded.get_string(name).map_err(|_| {
                format!(
                    "'headers[{name}]' expected type 'string', got unconvertible type '{}'",
                    http_header_value_type(raw),
                )
            })?;
            Ok((name.clone(), value))
        })
        .collect()
}

fn http_header_value_type(value: &DynValue) -> &'static str {
    match value {
        DynValue::Null => "nil",
        DynValue::Bool(_) => "bool",
        DynValue::Int(_) => "int",
        DynValue::Uint(_) => "uint64",
        DynValue::Float(_) => "float64",
        DynValue::String(_) | DynValue::ByteString(_) => "string",
        DynValue::Seq(_) => "[]interface {}",
        DynValue::Map(_) => "map[string]interface {}",
    }
}

impl ProxyAdapter for HttpAdapter {
    fn name(&self) -> &str {
        &self.name
    }
    fn proxy_type(&self) -> ProxyType {
        ProxyType::Http
    }
    fn support_udp(&self) -> bool {
        false
    }
    fn dial_tcp<'a>(
        &'a self,
        metadata: &'a Metadata,
        ctx: &'a DialContext,
    ) -> BoxFuture<'a, io::Result<BoxedStream>> {
        Box::pin(async move {
            let request = self.connect_request(&metadata.remote_address())?;
            let mut stream = dial_server_stream(
                &self.server,
                self.port,
                self.tls.as_ref().map(StreamTls::from),
                &StreamNetwork::Tcp,
                ctx,
            )
            .await?;

            stream.write_all(request.as_bytes()).await?;
            stream.flush().await?;

            let mut reader = BufReader::with_capacity(4096, stream);
            let response = read_connect_response(&mut reader).await?;
            let error = match response.status_code {
                200 => None,
                407 => Some("HTTP need auth".to_owned()),
                405 => Some("CONNECT method not allowed by proxy".to_owned()),
                code if code >= 500 => Some(match response.reason {
                    Some(reason) => format!("{code} {reason}"),
                    None => code.to_string(),
                }),
                code => Some(format!("can not connect remote err code: {code}")),
            };
            if let Some(error) = error {
                return Err(io::Error::new(io::ErrorKind::ConnectionRefused, error));
            }

            if reader.buffer().is_empty() {
                Ok(reader.into_inner())
            } else {
                let peer = reader.get_ref().as_ref().remote_ip();
                Ok(with_remote_ip(Box::new(reader), peer))
            }
        })
    }
    fn record_delay(&self, delay_ms: u16) {
        self.delays.push(delay_ms);
    }
    fn delay_history(&self) -> Vec<DelayHistory> {
        self.delays.history()
    }
    fn delay_store(&self) -> Option<&DelayStore> {
        Some(&self.delays)
    }
    fn alive(&self) -> bool {
        self.delays.alive()
    }
}
