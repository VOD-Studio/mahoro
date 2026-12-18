//! XHTTP carries proxy streams in HTTP requests: one full-duplex request (`stream-one`), a
//! streaming upload with a separate download (`stream-up`), or sequenced uploads with a
//! separate download (`packet-up`).

mod browser;
mod client;
mod padding;
mod reuse;
mod server;

pub use browser::apply_default_headers;
pub use client::{
    Client, ClientStream, DialFn, DialQuicFn, Dialed, HttpVersion, MakeTransport, QuicDialed,
    ReuseSet, Transport, quic_transport_config,
};
pub use padding::{generate_padding, huffman_encoded_len};
pub use reuse::ReuseManager;
pub use server::{ResponseBody, Server, ServerStream};

use std::collections::BTreeMap;
use std::fmt::Write as _;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use http::header::{CONTENT_TYPE, COOKIE, HeaderName, HeaderValue};
use http::{HeaderMap, Method};
use mahoro_common::structure::{DynValue, StructureDecoder};
use rand::RngExt as _;

pub const PLACEMENT_QUERY_IN_HEADER: &str = "queryInHeader";
pub const PLACEMENT_COOKIE: &str = "cookie";
pub const PLACEMENT_HEADER: &str = "header";
pub const PLACEMENT_QUERY: &str = "query";
pub const PLACEMENT_PATH: &str = "path";
pub const PLACEMENT_BODY: &str = "body";
pub const PLACEMENT_AUTO: &str = "auto";

/// Transport options shared by the client (`xhttp-opts`) and the server (`xhttp-config`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Config {
    pub host: String,
    pub path: String,
    pub mode: String,
    pub headers: Vec<(String, String)>,
    pub no_grpc_header: bool,
    pub x_padding_bytes: String,
    pub x_padding_obfs_mode: bool,
    pub x_padding_key: String,
    pub x_padding_header: String,
    pub x_padding_placement: String,
    pub x_padding_method: String,
    pub uplink_http_method: String,
    pub session_placement: String,
    pub session_key: String,
    pub session_table: String,
    pub session_length: String,
    pub seq_placement: String,
    pub seq_key: String,
    pub uplink_data_placement: String,
    pub uplink_data_key: String,
    pub uplink_chunk_size: String,
    pub no_sse_header: bool,
    pub sc_stream_up_server_secs: String,
    pub sc_max_buffered_posts: String,
    pub sc_max_each_post_bytes: String,
    pub sc_min_posts_interval_ms: String,
    pub max_receive_buffer_per_stream: u32,
    pub reuse: Option<ReuseConfig>,
    pub download: Option<Box<Config>>,
}

/// Connection reuse limits (`reuse-settings`, also called XMUX).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ReuseConfig {
    pub max_concurrency: String,
    pub max_connections: String,
    pub c_max_reuse_times: String,
    pub h_max_request_times: String,
    pub h_max_reusable_secs: String,
}

/// An inclusive integer range written as `n` or `min-max`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Range {
    pub min: i64,
    pub max: i64,
}

impl Range {
    pub const fn fixed(value: i64) -> Self {
        Self {
            min: value,
            max: value,
        }
    }

    /// Returns a uniformly chosen value in the range.
    pub fn rand(self) -> i64 {
        if self.min >= self.max {
            return self.min;
        }
        rand::rng().random_range(self.min..=self.max)
    }

    /// Parses `value`, or `fallback` when `value` is blank.
    pub fn parse(value: &str, fallback: &str) -> Result<Self, String> {
        if value.trim().is_empty() {
            parse_range(fallback)
        } else {
            parse_range(value)
        }
    }
}

fn parse_range(value: &str) -> Result<Range, String> {
    let trimmed = value.trim();
    let parts: Vec<&str> = trimmed.split('-').collect();
    if parts.len() == 1 {
        let value = atoi(parts[0])?;
        return Ok(Range::fixed(value));
    }
    if parts.len() != 2 {
        return Err(format!("invalid range: {value}"));
    }
    let min = atoi(parts[0].trim())?;
    let max = atoi(parts[1].trim())?;
    if min < 0 || max < min {
        return Err(format!("invalid range: {value}"));
    }
    Ok(Range { min, max })
}

/// Parses a decimal integer with Go's `strconv.Atoi` syntax and error text.
fn atoi(text: &str) -> Result<i64, String> {
    let digits = text.strip_prefix(['+', '-']).unwrap_or(text);
    if digits.is_empty() || !digits.bytes().all(|byte| byte.is_ascii_digit()) {
        return Err(format!(
            "strconv.Atoi: parsing {}: invalid syntax",
            go_quote(text)
        ));
    }
    text.parse::<i64>().map_err(|_| {
        format!(
            "strconv.Atoi: parsing {}: value out of range",
            go_quote(text)
        )
    })
}

fn go_quote(text: &str) -> String {
    let mut quoted = String::with_capacity(text.len() + 2);
    quoted.push('"');
    for character in text.chars() {
        match character {
            '"' => quoted.push_str("\\\""),
            '\\' => quoted.push_str("\\\\"),
            '\n' => quoted.push_str("\\n"),
            '\r' => quoted.push_str("\\r"),
            '\t' => quoted.push_str("\\t"),
            character if character.is_control() => {
                let _ = write!(quoted, "\\x{:02x}", u32::from(character));
            }
            character => quoted.push(character),
        }
    }
    quoted.push('"');
    quoted
}

/// The transfer mode a client uses.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Mode {
    StreamOne,
    StreamUp,
    PacketUp,
}

impl Mode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::StreamOne => "stream-one",
            Self::StreamUp => "stream-up",
            Self::PacketUp => "packet-up",
        }
    }
}

impl ReuseConfig {
    /// Returns the manager-wide concurrency and connection limits.
    pub fn manager_limits(&self) -> Result<(Range, Range), String> {
        let concurrency = Range::parse(&self.max_concurrency, "0")
            .map_err(|error| format!("invalid max-concurrency: {error}"))?;
        let connections = Range::parse(&self.max_connections, "0")
            .map_err(|error| format!("invalid max-connections: {error}"))?;
        Ok((concurrency, connections))
    }

    /// Returns the per-connection reuse, request and lifetime limits.
    pub fn entry_limits(&self) -> Result<(Range, Range, Range), String> {
        let reuse = Range::parse(&self.c_max_reuse_times, "0")
            .map_err(|error| format!("invalid c-max-reuse-times: {error}"))?;
        let requests = Range::parse(&self.h_max_request_times, "0")
            .map_err(|error| format!("invalid h-max-request-times: {error}"))?;
        let seconds = Range::parse(&self.h_max_reusable_secs, "0")
            .map_err(|error| format!("invalid h-max-reusable-secs: {error}"))?;
        Ok((reuse, requests, seconds))
    }
}

impl Config {
    pub fn normalized_mode(&self) -> &str {
        if self.mode.is_empty() {
            "auto"
        } else {
            &self.mode
        }
    }

    /// Resolves `auto` the way the reference client does.
    pub fn effective_mode(&self, has_reality: bool) -> &str {
        match self.normalized_mode() {
            "auto" if has_reality && self.download.is_some() => "stream-up",
            "auto" if has_reality => "stream-one",
            "auto" => "packet-up",
            mode => mode,
        }
    }

    pub fn normalized_path(&self) -> String {
        let mut path = if self.path.is_empty() {
            "/".to_owned()
        } else {
            self.path.clone()
        };
        if !path.starts_with('/') {
            path.insert(0, '/');
        }
        if (self.session_placement() == PLACEMENT_PATH || self.seq_placement() == PLACEMENT_PATH)
            && !path.ends_with('/')
        {
            path.push('/');
        }
        path
    }

    pub fn uplink_http_method(&self) -> &str {
        if self.uplink_http_method.is_empty() {
            "POST"
        } else {
            &self.uplink_http_method
        }
    }

    pub fn session_placement(&self) -> &str {
        if self.session_placement.is_empty() {
            PLACEMENT_PATH
        } else {
            &self.session_placement
        }
    }

    pub fn seq_placement(&self) -> &str {
        if self.seq_placement.is_empty() {
            PLACEMENT_PATH
        } else {
            &self.seq_placement
        }
    }

    pub fn uplink_data_placement(&self) -> &str {
        if self.uplink_data_placement.is_empty() {
            PLACEMENT_BODY
        } else {
            &self.uplink_data_placement
        }
    }

    pub fn session_key(&self) -> &str {
        if !self.session_key.is_empty() {
            return &self.session_key;
        }
        match self.session_placement() {
            PLACEMENT_HEADER => "X-Session",
            PLACEMENT_COOKIE | PLACEMENT_QUERY => "x_session",
            _ => "",
        }
    }

    pub fn seq_key(&self) -> &str {
        if !self.seq_key.is_empty() {
            return &self.seq_key;
        }
        match self.seq_placement() {
            PLACEMENT_HEADER => "X-Seq",
            PLACEMENT_COOKIE | PLACEMENT_QUERY => "x_seq",
            _ => "",
        }
    }

    pub fn x_padding_bytes(&self) -> Result<Range, String> {
        Range::parse(&self.x_padding_bytes, "100-1000")
            .map_err(|error| format!("invalid x-padding-bytes: {error}"))
    }

    pub fn sc_stream_up_server_secs(&self) -> Result<Range, String> {
        Range::parse(&self.sc_stream_up_server_secs, "20-80")
            .map_err(|error| format!("invalid sc-stream-up-server-secs: {error}"))
    }

    pub fn sc_max_buffered_posts(&self) -> Result<Range, String> {
        positive_range(&self.sc_max_buffered_posts, "30", "sc-max-buffered-posts")
    }

    pub fn sc_max_each_post_bytes(&self) -> Result<Range, String> {
        positive_range(
            &self.sc_max_each_post_bytes,
            "1000000",
            "sc-max-each-post-bytes",
        )
    }

    pub fn sc_min_posts_interval_ms(&self) -> Result<Range, String> {
        positive_range(
            &self.sc_min_posts_interval_ms,
            "30",
            "sc-min-posts-interval-ms",
        )
    }

    pub fn uplink_chunk_size(&self) -> Result<Range, String> {
        let mut size = Range::parse(&self.uplink_chunk_size, "0")
            .map_err(|error| format!("invalid uplink-chunk-size: {error}"))?;
        if size.max == 0 {
            return match self.uplink_data_placement() {
                PLACEMENT_COOKIE => Ok(Range {
                    min: 2 * 1024,
                    max: 3 * 1024,
                }),
                PLACEMENT_HEADER => Ok(Range {
                    min: 3 * 1024,
                    max: 4 * 1024,
                }),
                _ => self.sc_max_each_post_bytes(),
            };
        }
        if size.min < 64 {
            size.min = 64;
            if size.max < 64 {
                size.max = 64;
            }
        }
        Ok(size)
    }

    /// Whether a CORS response must allow credentials because a value rides in a cookie.
    fn uses_cookies(&self) -> bool {
        self.session_placement() == PLACEMENT_COOKIE
            || self.seq_placement() == PLACEMENT_COOKIE
            || self.x_padding_placement == PLACEMENT_COOKIE
            || self.uplink_data_placement() == PLACEMENT_COOKIE
    }

    /// Builds the session ID generator for `session-table` and `session-length`.
    pub fn session_ids(&self) -> Result<SessionIds, String> {
        let table = match self.session_table.as_str() {
            "" => return Ok(SessionIds::Hex),
            "uuid" => return Ok(SessionIds::Uuid),
            name => predefined_table(name).unwrap_or(name),
        };
        let length = Range::parse(&self.session_length, "16-32")
            .map_err(|error| format!("invalid session-length: {error}"))?;
        if !room_is_large_enough(table.len() as u128, length) {
            return Err("session-table or session-length is too small".to_owned());
        }
        if length.min <= 0 {
            return Err("session-length must be greater than 0".to_owned());
        }
        if !table.is_ascii() {
            return Err("session-table must contain only ASCII characters".to_owned());
        }
        Ok(SessionIds::Table {
            table: table.as_bytes().to_vec(),
            length,
        })
    }

    /// Returns the request headers before padding and session metadata.
    pub(crate) fn request_headers(&self) -> Result<HeaderMap, String> {
        let mut headers = HeaderMap::new();
        for (name, value) in &self.headers {
            if name.eq_ignore_ascii_case("host") {
                continue;
            }
            let name = HeaderName::from_bytes(name.as_bytes())
                .map_err(|_| format!("net/http: invalid header field name {}", go_quote(name)))?;
            let value = HeaderValue::from_str(value).map_err(|_| {
                format!(
                    "net/http: invalid header field value for {}",
                    go_quote(name.as_str())
                )
            })?;
            headers.insert(name, value);
        }
        apply_default_headers(&mut headers, "fetch");
        Ok(headers)
    }
}

fn positive_range(value: &str, fallback: &str, name: &str) -> Result<Range, String> {
    let range =
        Range::parse(value, fallback).map_err(|error| format!("invalid {name}: {error}"))?;
    if range.max == 0 {
        return Err(format!("invalid {name}: must be greater than zero"));
    }
    Ok(range)
}

fn predefined_table(name: &str) -> Option<&'static str> {
    Some(match name {
        "ALPHABET" => "ABCDEFGHIJKLMNOPQRSTUVWXYZ",
        "Alphabet" => "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz",
        "BASE36" => "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ",
        "Base62" => "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz",
        "HEX" => "0123456789ABCDEF",
        "alphabet" => "abcdefghijklmnopqrstuvwxyz",
        "base36" => "0123456789abcdefghijklmnopqrstuvwxyz",
        "hex" => "0123456789abcdef",
        "number" => "0123456789",
        _ => return None,
    })
}

/// Whether `table^min + ... + table^max` reaches the 2^31 identifiers the reference requires.
fn room_is_large_enough(table: u128, length: Range) -> bool {
    const REQUIRED: u128 = 2 << 30;
    if length.max < length.min {
        return false;
    }
    if table <= 1 {
        let terms = (length.max - length.min) as u128 + 1;
        return table == 1 && terms >= REQUIRED;
    }
    let mut sum: u128 = 0;
    for exponent in length.min..=length.max {
        let term = u32::try_from(exponent)
            .ok()
            .and_then(|exponent| table.checked_pow(exponent))
            .unwrap_or(u128::MAX);
        sum = sum.saturating_add(term);
        if sum >= REQUIRED {
            return true;
        }
    }
    false
}

/// Session identifier generator for one client.
#[derive(Clone, Debug)]
pub enum SessionIds {
    Hex,
    Uuid,
    Table { table: Vec<u8>, length: Range },
}

impl SessionIds {
    pub fn generate(&self) -> String {
        match self {
            Self::Hex => hex::encode(rand::random::<[u8; 16]>()),
            Self::Uuid => uuid::Uuid::new_v4().to_string(),
            Self::Table { table, length } => {
                let count = usize::try_from(length.rand()).unwrap_or_default();
                let mut rng = rand::rng();
                (0..count)
                    .map(|_| char::from(table[rng.random_range(0..table.len())]))
                    .collect()
            }
        }
    }
}

/// An HTTP request under construction, before it becomes an `http::Request`.
#[derive(Clone, Debug)]
pub(crate) struct RequestTemplate {
    pub method: Method,
    pub host: String,
    pub path: String,
    pub query: BTreeMap<String, String>,
    pub headers: HeaderMap,
}

impl RequestTemplate {
    pub fn new(method: Method, host: &str, path: String, headers: HeaderMap) -> Self {
        Self {
            method,
            host: host.to_owned(),
            path,
            query: BTreeMap::new(),
            headers,
        }
    }

    pub fn path_and_query(&self) -> String {
        let mut target = escape_path(&self.path);
        let query = self.encoded_query();
        if !query.is_empty() {
            target.push('?');
            target.push_str(&query);
        }
        target
    }

    fn encoded_query(&self) -> String {
        form_urlencoded::Serializer::new(String::new())
            .extend_pairs(&self.query)
            .finish()
    }

    pub fn add_cookie(&mut self, name: &str, value: &str) {
        let cookie = format!(
            "{}={}",
            name.replace(['\n', '\r'], "-"),
            sanitize_cookie_value(value)
        );
        let combined = match self
            .headers
            .get(COOKIE)
            .and_then(|value| value.to_str().ok())
        {
            Some(existing) if !existing.is_empty() => format!("{existing}; {cookie}"),
            _ => cookie,
        };
        if let Ok(value) = HeaderValue::from_str(&combined) {
            self.headers.insert(COOKIE, value);
        }
    }

    pub fn set_header(&mut self, name: &str, value: &str) {
        if let (Ok(name), Ok(value)) = (
            HeaderName::from_bytes(name.as_bytes()),
            HeaderValue::from_str(value),
        ) {
            self.headers.insert(name, value);
        }
    }

    pub fn set_grpc_content_type(&mut self) {
        self.headers
            .insert(CONTENT_TYPE, HeaderValue::from_static("application/grpc"));
    }
}

fn sanitize_cookie_value(value: &str) -> String {
    let valid: String = value
        .chars()
        .filter(|&character| {
            (' '..'\u{7f}').contains(&character) && !matches!(character, '"' | ';' | '\\')
        })
        .collect();
    if valid.contains([' ', ',']) {
        format!("\"{valid}\"")
    } else {
        valid
    }
}

/// Escapes a URL path with the reference `encodePath` rules.
pub(crate) fn escape_path(path: &str) -> String {
    let mut escaped = String::with_capacity(path.len());
    for byte in path.bytes() {
        if byte.is_ascii_alphanumeric()
            || matches!(
                byte,
                b'-' | b'_'
                    | b'.'
                    | b'~'
                    | b'$'
                    | b'&'
                    | b'+'
                    | b','
                    | b'/'
                    | b':'
                    | b';'
                    | b'='
                    | b'@'
            )
        {
            escaped.push(char::from(byte));
        } else {
            let _ = write!(escaped, "%{byte:02X}");
        }
    }
    escaped
}

fn append_to_path(path: &mut String, value: &str) {
    if !path.ends_with('/') {
        path.push('/');
    }
    path.push_str(value);
}

impl Config {
    /// Places the session ID and sequence number where the server expects them.
    pub(crate) fn apply_meta(&self, request: &mut RequestTemplate, session: &str, seq: &str) {
        for (value, placement, key) in [
            (session, self.session_placement(), self.session_key()),
            (seq, self.seq_placement(), self.seq_key()),
        ] {
            if value.is_empty() {
                continue;
            }
            match placement {
                PLACEMENT_PATH => append_to_path(&mut request.path, value),
                PLACEMENT_QUERY => {
                    request.query.insert(key.to_owned(), value.to_owned());
                }
                PLACEMENT_HEADER => request.set_header(key, value),
                PLACEMENT_COOKIE => request.add_cookie(key, value),
                _ => {}
            }
        }
    }

    /// Applies padding the way the reference client does for every request.
    pub(crate) fn apply_request_padding(
        &self,
        request: &mut RequestTemplate,
    ) -> Result<(), String> {
        let length = self.x_padding_bytes()?.rand();
        let (placement, key, header, method) = if self.x_padding_obfs_mode {
            (
                self.x_padding_placement.as_str(),
                self.x_padding_key.as_str(),
                self.x_padding_header.as_str(),
                self.x_padding_method.as_str(),
            )
        } else {
            (PLACEMENT_QUERY_IN_HEADER, "x_padding", "Referer", "")
        };
        let value = generate_padding(method, length);
        match placement {
            PLACEMENT_HEADER => request.set_header(header, &value),
            PLACEMENT_QUERY_IN_HEADER => {
                let url = format!(
                    "https://{}{}?{key}={value}",
                    request.host,
                    escape_path(&request.path)
                );
                request.set_header(header, &url);
            }
            PLACEMENT_COOKIE if !key.is_empty() && !value.is_empty() => {
                request.add_cookie(key, &value);
            }
            PLACEMENT_QUERY if !key.is_empty() && !value.is_empty() => {
                request.query.insert(key.to_owned(), value);
            }
            _ => {}
        }
        Ok(())
    }

    /// Builds a streaming upload or a download request.
    pub(crate) fn stream_request(
        &self,
        method: Method,
        session: &str,
        has_body: bool,
    ) -> Result<RequestTemplate, String> {
        let mut request = RequestTemplate::new(
            method,
            &self.host,
            self.normalized_path(),
            self.request_headers()?,
        );
        self.apply_request_padding(&mut request)?;
        self.apply_meta(&mut request, session, "");
        if has_body && !self.no_grpc_header {
            request.set_grpc_content_type();
        }
        Ok(request)
    }

    /// Builds one `packet-up` upload. Returns the request and the body that remains.
    pub(crate) fn packet_request(
        &self,
        session: &str,
        seq: u64,
        data: &[u8],
    ) -> Result<(RequestTemplate, Option<Vec<u8>>), String> {
        let method = Method::from_bytes(self.uplink_http_method().as_bytes()).map_err(|_| {
            format!(
                "net/http: invalid method {}",
                go_quote(self.uplink_http_method())
            )
        })?;
        let placement = self.uplink_data_placement();
        let mut body = None;
        let mut request = match placement {
            PLACEMENT_BODY | PLACEMENT_AUTO => {
                body = Some(data.to_vec());
                RequestTemplate::new(
                    method,
                    &self.host,
                    self.normalized_path(),
                    self.request_headers()?,
                )
            }
            PLACEMENT_HEADER => {
                let mut headers = self.request_headers()?;
                let chunk_size = self.uplink_chunk_size()?;
                for (index, chunk) in encoded_chunks(data, chunk_size).into_iter().enumerate() {
                    let name = format!("{}-{index}", self.uplink_data_key);
                    if let (Ok(name), Ok(value)) = (
                        HeaderName::from_bytes(name.as_bytes()),
                        HeaderValue::from_str(&chunk),
                    ) {
                        headers.insert(name, value);
                    }
                }
                RequestTemplate::new(method, &self.host, self.normalized_path(), headers)
            }
            PLACEMENT_COOKIE => {
                let chunk_size = self.uplink_chunk_size()?;
                let mut request = RequestTemplate::new(
                    method,
                    &self.host,
                    self.normalized_path(),
                    self.request_headers()?,
                );
                for (index, chunk) in encoded_chunks(data, chunk_size).into_iter().enumerate() {
                    request.add_cookie(&format!("{}_{index}", self.uplink_data_key), &chunk);
                }
                request
            }
            _ => RequestTemplate::new(method, &self.host, self.normalized_path(), HeaderMap::new()),
        };
        self.apply_request_padding(&mut request)?;
        self.apply_meta(&mut request, session, &seq.to_string());
        Ok((request, body))
    }
}

/// Which option set a configuration map holds.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Side {
    /// A proxy's `xhttp-opts`.
    Client,
    /// A listener's `xhttp-config`.
    Server,
}

impl Config {
    /// Decodes `xhttp-opts` or `xhttp-config`. Only keys of that side are read. The client's
    /// `reuse-settings` and `download-settings` are left to the caller.
    pub fn decode(fields: &StructureDecoder<'_>, side: Side) -> Result<Self, String> {
        let text = |key: &str| {
            fields
                .get_string_opt(key)
                .map(Option::unwrap_or_default)
                .map_err(|error| error.to_string())
        };
        let flag = |key: &str| {
            fields
                .get_bool_opt(key)
                .map(Option::unwrap_or_default)
                .map_err(|error| error.to_string())
        };
        let mut config = Self {
            host: text("host")?,
            path: text("path")?,
            mode: text("mode")?,
            x_padding_bytes: text("x-padding-bytes")?,
            x_padding_obfs_mode: flag("x-padding-obfs-mode")?,
            x_padding_key: text("x-padding-key")?,
            x_padding_header: text("x-padding-header")?,
            x_padding_placement: text("x-padding-placement")?,
            x_padding_method: text("x-padding-method")?,
            uplink_http_method: text("uplink-http-method")?,
            session_placement: text("session-placement")?,
            session_key: text("session-key")?,
            seq_placement: text("seq-placement")?,
            seq_key: text("seq-key")?,
            uplink_data_placement: text("uplink-data-placement")?,
            uplink_data_key: text("uplink-data-key")?,
            uplink_chunk_size: text("uplink-chunk-size")?,
            sc_max_each_post_bytes: text("sc-max-each-post-bytes")?,
            ..Self::default()
        };
        match side {
            Side::Client => {
                config.headers = decode_headers(fields.get("headers"))?;
                config.no_grpc_header = flag("no-grpc-header")?;
                config.session_table = text("session-table")?;
                config.session_length = text("session-length")?;
                config.sc_min_posts_interval_ms = text("sc-min-posts-interval-ms")?;
            }
            Side::Server => {
                config.no_sse_header = flag("no-sse-header")?;
                config.sc_stream_up_server_secs = text("sc-stream-up-server-secs")?;
                config.sc_max_buffered_posts = text("sc-max-buffered-posts")?;
            }
        }
        Ok(config)
    }
}

/// Decodes a `headers` map of strings.
pub fn decode_headers(value: Option<&DynValue>) -> Result<Vec<(String, String)>, String> {
    let headers = match value {
        None | Some(DynValue::Null) => return Ok(Vec::new()),
        Some(DynValue::Map(headers)) => headers,
        Some(_) => return Err("'headers' is not a map".to_owned()),
    };
    let decoder = StructureDecoder::new_proxy_or_inbound(headers);
    headers
        .keys()
        .map(|name| {
            let value = decoder
                .get_string_opt(name)
                .map_err(|error| error.to_string())?
                .unwrap_or_default();
            Ok((name.clone(), value))
        })
        .collect()
}

impl ReuseConfig {
    /// Decodes `reuse-settings`, returning it with `h-keep-alive-period` in seconds.
    pub fn decode(value: Option<&DynValue>) -> Result<Option<(Self, i64)>, String> {
        let fields = match value {
            None | Some(DynValue::Null) => return Ok(None),
            Some(DynValue::Map(fields)) => StructureDecoder::new_proxy_or_inbound(fields),
            Some(_) => return Err("'reuse-settings' is not a map".to_owned()),
        };
        let text = |key: &str| {
            fields
                .get_string_opt(key)
                .map(Option::unwrap_or_default)
                .map_err(|error| error.to_string())
        };
        let keep_alive = fields
            .get_i64_opt("h-keep-alive-period")
            .map_err(|error| error.to_string())?
            .unwrap_or_default();
        Ok(Some((
            Self {
                max_concurrency: text("max-concurrency")?,
                max_connections: text("max-connections")?,
                c_max_reuse_times: text("c-max-reuse-times")?,
                h_max_request_times: text("h-max-request-times")?,
                h_max_reusable_secs: text("h-max-reusable-secs")?,
            },
            keep_alive,
        )))
    }
}

fn encoded_chunks(data: &[u8], size: Range) -> Vec<String> {
    let encoded = URL_SAFE_NO_PAD.encode(data);
    let mut rest = encoded.as_str();
    let mut chunks = Vec::new();
    while !rest.is_empty() {
        let size = usize::try_from(size.rand()).unwrap_or(usize::MAX).max(1);
        let (chunk, tail) = rest.split_at(size.min(rest.len()));
        chunks.push(chunk.to_owned());
        rest = tail;
    }
    chunks
}

#[cfg(test)]
mod tests;
