//! Hysteria 2 Realm registration, event delivery, and connection rendezvous.

use std::borrow::Cow;
use std::collections::HashMap;
use std::convert::Infallible;
use std::io;
use std::net::{IpAddr, Ipv6Addr, SocketAddr};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;

use bytes::Bytes;
use futures_util::stream;
use http::{HeaderMap, Method, Response, StatusCode, header};
use http_body::Frame;
use http_body_util::{BodyExt, Full, StreamBody, combinators::UnsyncBoxBody};
use hyper::body::Incoming;
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper_util::rt::{TokioIo, TokioTimer};
use mahoro_core::config::NamedRealm;
use percent_encoding::{AsciiSet, NON_ALPHANUMERIC, percent_decode_str, percent_encode};
use regex::Regex;
use serde::de::{Deserialize, Deserializer, MapAccess, Visitor};
use serde_json::{Value, json};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::sync::{mpsc, oneshot, watch};
use tokio::time::Instant;

const TTL: Duration = Duration::from_secs(60);
const REQUEST_TIMEOUT: Duration = Duration::from_secs(10);
const CAPACITY: usize = 16;
const MAX_BODY: usize = 4 * 1024;
const ESCAPED_PATH: &AsciiSet = &NON_ALPHANUMERIC
    .remove(b'-')
    .remove(b'_')
    .remove(b'.')
    .remove(b'~')
    .remove(b'$')
    .remove(b'&')
    .remove(b'+')
    .remove(b',')
    .remove(b'/')
    .remove(b':')
    .remove(b';')
    .remove(b'=')
    .remove(b'@');

type Body = UnsyncBoxBody<Bytes, Infallible>;
type Reply = Result<Response<Body>, Failure>;

pub struct RealmServer {
    options: NamedRealm,
    pattern: Regex,
    sessions: Mutex<Sessions>,
}

impl RealmServer {
    pub fn new(options: NamedRealm) -> Result<Self, String> {
        let pattern =
            Regex::new(&normalize_pattern(&options.realm_name_pattern)).map_err(|error| {
                format!(
                    "invalid realm name pattern {:?}: {error}",
                    options.realm_name_pattern
                )
            })?;
        Ok(Self {
            options,
            pattern,
            sessions: Mutex::default(),
        })
    }

    pub async fn reap(&self) {
        let mut timer = tokio::time::interval(Duration::from_secs(1));
        loop {
            timer.tick().await;
            self.sessions().expire(Instant::now());
        }
    }

    pub async fn serve<IO>(&self, stream: IO, peer: SocketAddr) -> io::Result<()>
    where
        IO: AsyncRead + AsyncWrite + Unpin,
    {
        http1::Builder::new()
            .timer(TokioTimer::new())
            .header_read_timeout(REQUEST_TIMEOUT)
            .serve_connection(
                TokioIo::new(stream),
                service_fn(|request| async {
                    let (head, body) = request.into_parts();
                    let reply = self
                        .route(&head.method, head.uri.path(), &head.headers, peer, body)
                        .await;
                    Ok::<_, Infallible>(reply.unwrap_or_else(Failure::response))
                }),
            )
            .await
            .map_err(io::Error::other)
    }

    fn sessions(&self) -> MutexGuard<'_, Sessions> {
        self.sessions.lock().expect("Realm session lock")
    }

    async fn route(
        &self,
        method: &Method,
        path: &str,
        headers: &HeaderMap,
        peer: SocketAddr,
        body: Incoming,
    ) -> Reply {
        let path = routing_path(path);
        let (name, action) = route(method, &path)?;
        if !self.pattern.is_match(name) {
            return Err(Failure::bad("invalid realm name"));
        }
        let token = headers
            .get(header::AUTHORIZATION)
            .and_then(|value| value.to_str().ok())
            .and_then(|value| value.strip_prefix("Bearer "))
            .unwrap_or_default();
        if matches!(action, Action::Register | Action::Connect)
            && (self.options.token.is_empty() || token != self.options.token)
        {
            return Err(Failure::token("invalid realm token"));
        }
        match action {
            Action::Register => {
                self.register(name, self.client_ip(headers, peer), body)
                    .await
            }
            Action::Deregister => {
                let mut sessions = self.sessions();
                sessions.authorized(name, token)?;
                sessions.remove(name);
                Ok(no_content())
            }
            Action::Events => self.events(name, token),
            Action::Heartbeat => self.heartbeat(name, token, body).await,
            Action::Connect => self.connect(name, body).await,
            Action::Reply(nonce) => self.connect_reply(name, token, nonce, body).await,
        }
    }

    fn client_ip(&self, headers: &HeaderMap, peer: SocketAddr) -> String {
        if let Some(value) = headers
            .get(self.options.trusted_proxy_header.as_str())
            .and_then(|value| value.to_str().ok())
            .and_then(|value| value.split(',').next())
        {
            let value = value.trim();
            let host = split_host_port(value).map_or(value, |(host, _)| host);
            if let Some(ip) = canonical_ip(host) {
                return ip;
            }
        }
        peer.ip().to_canonical().to_string()
    }

    async fn register(&self, name: &str, ip: String, body: Incoming) -> Reply {
        let body = read_object(body, false).await?;
        let addresses = require_addresses(&body)?;
        let mut sessions = self.sessions();
        if sessions.realms.contains_key(name) {
            return Err(Failure(
                StatusCode::CONFLICT,
                "realm_taken",
                "realm already registered".into(),
            ));
        }
        if at_limit(sessions.realms.len(), self.options.max_realms) {
            return Err(Failure(
                StatusCode::TOO_MANY_REQUESTS,
                "realm_limit_reached",
                "global realm limit reached".into(),
            ));
        }
        if at_limit(
            sessions.ip_counts.get(&ip).copied().unwrap_or_default(),
            self.options.max_realms_per_ip,
        ) {
            return Err(Failure(
                StatusCode::TOO_MANY_REQUESTS,
                "ip_limit_reached",
                "per-ip realm limit reached".into(),
            ));
        }
        let mut random = [0; 16];
        getrandom::fill(&mut random).map_err(|_| {
            Failure(
                StatusCode::INTERNAL_SERVER_ERROR,
                "bad_request",
                "failed to generate session token".into(),
            )
        })?;
        let token = hex::encode(random);
        *sessions.ip_counts.entry(ip.clone()).or_default() += 1;
        sessions
            .realms
            .insert(name.to_owned(), Session::new(token.clone(), ip, addresses));
        Ok(json_response(
            StatusCode::OK,
            json!({"session_id": token, "ttl": TTL.as_secs()}),
        ))
    }

    fn events(&self, name: &str, token: &str) -> Reply {
        let mut sessions = self.sessions();
        let session = sessions.authorized(name, token)?;
        let reader = session.events_reader.clone();
        let closed = session.closed.subscribe();
        let messages = stream::unfold((reader, closed), |(reader, mut closed)| async move {
            let event = tokio::select! {
                biased;
                _ = closed.changed() => None,
                event = async { reader.lock().await.recv().await } => event,
            }?;
            let frame = Frame::data(Bytes::from(format!(
                "event: {}\ndata: {}\n\n",
                event.kind, event.data
            )));
            Some((Ok(frame), (reader, closed)))
        });
        Ok(Response::builder()
            .header(header::CONTENT_TYPE, "text/event-stream")
            .header(header::CACHE_CONTROL, "no-cache")
            .header(header::CONNECTION, "keep-alive")
            .body(StreamBody::new(messages).boxed_unsync())
            .expect("valid Realm event stream"))
    }

    async fn heartbeat(&self, name: &str, token: &str, body: Incoming) -> Reply {
        self.sessions().authorized(name, token)?;
        let body = read_object(body, true).await?;
        let addresses = addresses(&body)?.map(validate_addresses).transpose()?;
        let mut sessions = self.sessions();
        let session = sessions.authorized(name, token)?;
        if let Some(addresses) = addresses {
            session.addresses = addresses;
        }
        session.expires = Instant::now() + TTL;
        let data = json!({"ttl": TTL.as_secs()});
        let _ = session.events.try_send(Event {
            kind: "heartbeat_ack",
            data: data.clone(),
        });
        Ok(json_response(StatusCode::OK, data))
    }

    async fn connect(&self, name: &str, body: Incoming) -> Reply {
        let body = read_object(body, false).await?;
        let addresses = addresses(&body)?;
        let nonce = string(&body, "nonce")?;
        let obfs = string(&body, "obfs")?;
        let addresses = validate_addresses(addresses.unwrap_or_default())?;
        validate_hex("nonce", nonce, 32)?;
        validate_hex("obfs", obfs, 64)?;
        let identity = Arc::new(());
        let mut guard = PendingGuard {
            server: self,
            realm: name,
            nonce,
            identity: None,
        };
        let (mut server_addresses, receiver) = {
            let mut sessions = self.sessions();
            let session = sessions
                .realms
                .get_mut(name)
                .filter(|session| Instant::now() <= session.expires)
                .ok_or_else(Failure::missing_realm)?;
            if session.pending.len() >= CAPACITY || session.pending.contains_key(nonce) {
                return Err(Failure::busy("too many in-flight connect attempts"));
            }
            let (sender, receiver) = oneshot::channel();
            // Register the reply before publishing the event so an immediate response can find it.
            session.pending.insert(
                nonce.to_owned(),
                Pending {
                    identity: identity.clone(),
                    sender,
                },
            );
            guard.identity = Some(identity);
            let event = Event {
                kind: "punch",
                data: json!({
                    "addresses": addresses, "nonce": nonce, "obfs": obfs,
                }),
            };
            session
                .events
                .try_send(event)
                .map_err(|_| Failure::busy("server event buffer full"))?;
            (session.addresses.clone(), receiver)
        };
        match tokio::time::timeout(REQUEST_TIMEOUT, receiver).await {
            Ok(Ok(replacement)) => server_addresses = replacement,
            Ok(Err(_)) => return Err(Failure::missing_realm()),
            Err(_) => {}
        }
        Ok(json_response(
            StatusCode::OK,
            json!({
                "addresses": server_addresses, "nonce": nonce, "obfs": obfs,
            }),
        ))
    }

    async fn connect_reply(&self, name: &str, token: &str, nonce: &str, body: Incoming) -> Reply {
        validate_hex("nonce", nonce, 32)?;
        self.sessions().authorized(name, token)?;
        let body = read_object(body, false).await?;
        let addresses = require_addresses(&body)?;
        let mut sessions = self.sessions();
        let session = sessions.authorized(name, token)?;
        let pending = session.pending.remove(nonce).ok_or_else(|| {
            Failure(
                StatusCode::NOT_FOUND,
                "attempt_not_found",
                "no pending attempt for nonce".into(),
            )
        })?;
        let _ = pending.sender.send(addresses);
        Ok(no_content())
    }
}

#[derive(Default)]
struct Sessions {
    realms: HashMap<String, Session>,
    ip_counts: HashMap<String, usize>,
}

impl Sessions {
    fn authorized(&mut self, name: &str, token: &str) -> Result<&mut Session, Failure> {
        self.realms
            .get_mut(name)
            .filter(|session| token == session.token && Instant::now() <= session.expires)
            .ok_or_else(|| Failure::token("invalid session token"))
    }

    fn remove(&mut self, name: &str) {
        if let Some(session) = self.realms.remove(name) {
            decrement(&mut self.ip_counts, &session.ip);
        }
    }

    fn expire(&mut self, now: Instant) {
        self.realms.retain(|_, session| {
            if now > session.expires {
                decrement(&mut self.ip_counts, &session.ip);
                false
            } else {
                true
            }
        });
    }
}

fn decrement(counts: &mut HashMap<String, usize>, ip: &str) {
    let count = counts.get_mut(ip).expect("Realm IP count");
    *count -= 1;
    if *count == 0 {
        counts.remove(ip);
    }
}

fn at_limit(count: usize, limit: i64) -> bool {
    limit > 0 && (count as u64) >= limit as u64
}

struct Session {
    token: String,
    ip: String,
    addresses: Vec<String>,
    expires: Instant,
    closed: watch::Sender<()>,
    events: mpsc::Sender<Event>,
    events_reader: Arc<tokio::sync::Mutex<mpsc::Receiver<Event>>>,
    pending: HashMap<String, Pending>,
}

impl Session {
    fn new(token: String, ip: String, addresses: Vec<String>) -> Self {
        let (events, reader) = mpsc::channel(CAPACITY);
        Self {
            token,
            ip,
            addresses,
            expires: Instant::now() + TTL,
            closed: watch::channel(()).0,
            events,
            events_reader: Arc::new(tokio::sync::Mutex::new(reader)),
            pending: HashMap::new(),
        }
    }
}

struct Event {
    kind: &'static str,
    data: Value,
}

struct Pending {
    identity: Arc<()>,
    sender: oneshot::Sender<Vec<String>>,
}

struct PendingGuard<'a> {
    server: &'a RealmServer,
    realm: &'a str,
    nonce: &'a str,
    identity: Option<Arc<()>>,
}

impl Drop for PendingGuard<'_> {
    fn drop(&mut self) {
        let Some(identity) = &self.identity else {
            return;
        };
        if let Some(session) = self.server.sessions().realms.get_mut(self.realm)
            && session
                .pending
                .get(self.nonce)
                .is_some_and(|pending| Arc::ptr_eq(identity, &pending.identity))
        {
            session.pending.remove(self.nonce);
        }
    }
}

enum Action<'a> {
    Register,
    Deregister,
    Events,
    Heartbeat,
    Connect,
    Reply(&'a str),
}

fn normalize_pattern(pattern: &str) -> String {
    let mut output = String::with_capacity(pattern.len());
    let mut chars = pattern.chars();
    while let Some(ch) = chars.next() {
        if ch != '\\' {
            output.push(ch);
            continue;
        }
        match chars.next() {
            Some('d') => output.push_str("[0-9]"),
            Some('D') => output.push_str("[^0-9]"),
            Some('w') => output.push_str("[0-9A-Za-z_]"),
            Some('W') => output.push_str("[^0-9A-Za-z_]"),
            Some('s') => output.push_str(r"[\t\n\f\r ]"),
            Some('S') => output.push_str(r"[^\t\n\f\r ]"),
            Some('b') => output.push_str(r"(?-u:\b)"),
            Some('B') => output.push_str(r"(?-u:\B)"),
            Some('Q') => {
                let (literal, rest) = chars
                    .as_str()
                    .split_once(r"\E")
                    .unwrap_or((chars.as_str(), ""));
                output.push_str(&regex::escape(literal));
                chars = rest.chars();
            }
            escape => {
                output.push('\\');
                output.extend(escape);
            }
        }
    }
    output
}

fn routing_path(path: &str) -> Cow<'_, str> {
    if path.contains('%') {
        let decoded = percent_decode_str(path).collect::<Vec<_>>();
        // Go's router uses RawPath when the supplied escapes differ from net/url's default.
        if percent_encode(&decoded, ESCAPED_PATH).to_string() == path {
            return Cow::Owned(String::from_utf8_lossy(&decoded).into_owned());
        }
    }
    Cow::Borrowed(path)
}

fn route<'a>(method: &Method, path: &'a str) -> Result<(&'a str, Action<'a>), Failure> {
    let method_not_allowed = || {
        Failure(
            StatusCode::METHOD_NOT_ALLOWED,
            "bad_request",
            "method not allowed".into(),
        )
    };
    if !matches!(
        method.as_str(),
        "CONNECT" | "DELETE" | "GET" | "HEAD" | "OPTIONS" | "PATCH" | "POST" | "PUT" | "TRACE"
    ) {
        return Err(method_not_allowed());
    }
    let unknown = || Failure(StatusCode::NOT_FOUND, "not_found", "unknown path".into());
    let mut parts = path.strip_prefix("/v1/").ok_or_else(unknown)?.split('/');
    let name = parts
        .next()
        .filter(|name| !name.is_empty())
        .ok_or_else(unknown)?;
    let (action, allowed) = match (parts.next(), parts.next(), parts.next()) {
        (None, None, None) if *method == Method::DELETE => (Action::Deregister, Method::DELETE),
        (None, None, None) => (Action::Register, Method::POST),
        (Some("events"), None, None) => (Action::Events, Method::GET),
        (Some("heartbeat"), None, None) => (Action::Heartbeat, Method::POST),
        (Some("connect"), None, None) => (Action::Connect, Method::POST),
        (Some("connects"), Some(nonce), None) if !nonce.is_empty() => {
            (Action::Reply(nonce), Method::POST)
        }
        _ => return Err(unknown()),
    };
    if *method == allowed {
        Ok((name, action))
    } else {
        Err(method_not_allowed())
    }
}

struct Failure(StatusCode, &'static str, Cow<'static, str>);

impl Failure {
    fn bad(message: impl Into<Cow<'static, str>>) -> Self {
        Self(StatusCode::BAD_REQUEST, "bad_request", message.into())
    }

    fn token(message: &'static str) -> Self {
        Self(StatusCode::UNAUTHORIZED, "invalid_token", message.into())
    }

    fn busy(message: &'static str) -> Self {
        Self(
            StatusCode::SERVICE_UNAVAILABLE,
            "rate_limited",
            message.into(),
        )
    }

    fn missing_realm() -> Self {
        Self(
            StatusCode::NOT_FOUND,
            "realm_not_found",
            "realm not registered".into(),
        )
    }

    fn response(self) -> Response<Body> {
        json_response(self.0, json!({"error": self.1, "message": self.2}))
    }
}

fn json_response(status: StatusCode, json: Value) -> Response<Body> {
    Response::builder()
        .status(status)
        .header(header::CONTENT_TYPE, "application/json")
        .body(Full::new(Bytes::from(format!("{json}\n"))).boxed_unsync())
        .expect("valid Realm JSON response")
}

fn no_content() -> Response<Body> {
    Response::builder()
        .status(StatusCode::NO_CONTENT)
        .body(Full::new(Bytes::new()).boxed_unsync())
        .expect("valid empty Realm response")
}

#[derive(Default)]
struct RequestFields(Vec<(String, Value)>);

impl RequestFields {
    fn values<'a>(&'a self, name: &'a str) -> impl Iterator<Item = &'a Value> {
        self.0
            .iter()
            .filter(move |(key, _)| key.eq_ignore_ascii_case(name))
            .map(|(_, value)| value)
    }
}

impl<'de> Deserialize<'de> for RequestFields {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct FieldsVisitor;

        impl<'de> Visitor<'de> for FieldsVisitor {
            type Value = RequestFields;

            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("a Realm request object")
            }

            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
                let mut fields = Vec::new();
                while let Some(entry) = map.next_entry()? {
                    fields.push(entry);
                }
                Ok(RequestFields(fields))
            }
        }

        deserializer.deserialize_map(FieldsVisitor)
    }
}

async fn read_object(mut body: Incoming, allow_empty: bool) -> Result<RequestFields, Failure> {
    let malformed = || Failure::bad("invalid json");
    let mut bytes = Vec::new();
    while let Some(frame) = body.frame().await {
        let Ok(chunk) = frame.map_err(|_| malformed())?.into_data() else {
            continue;
        };
        let room = MAX_BODY - bytes.len();
        bytes.extend_from_slice(&chunk[..room.min(chunk.len())]);
        let mut input =
            serde_json::Deserializer::from_slice(&bytes).into_iter::<Option<RequestFields>>();
        match input.next() {
            Some(Ok(value)) => return Ok(value.unwrap_or_default()),
            Some(Err(error)) if !error.is_eof() => return Err(malformed()),
            _ if chunk.len() > room => return Err(malformed()),
            _ => {}
        }
    }
    if allow_empty
        && bytes
            .iter()
            .all(|byte| matches!(byte, b' ' | b'\t' | b'\r' | b'\n'))
    {
        Ok(RequestFields::default())
    } else {
        Err(malformed())
    }
}

fn string<'a>(body: &'a RequestFields, name: &'a str) -> Result<&'a str, Failure> {
    let mut result = "";
    for value in body.values(name) {
        match value {
            Value::String(value) => result = value,
            Value::Null => {}
            _ => return Err(Failure::bad("invalid json")),
        }
    }
    Ok(result)
}

fn require_addresses(body: &RequestFields) -> Result<Vec<String>, Failure> {
    validate_addresses(addresses(body)?.unwrap_or_default())
}

fn addresses(body: &RequestFields) -> Result<Option<Vec<String>>, Failure> {
    let mut result = None;
    for value in body.values("addresses") {
        match value {
            Value::Array(values) => {
                let mut addresses = Vec::with_capacity(values.len());
                for value in values {
                    match value {
                        Value::String(address) => addresses.push(address.clone()),
                        Value::Null => addresses.push(String::new()),
                        _ => return Err(Failure::bad("invalid json")),
                    }
                }
                result = Some(addresses);
            }
            Value::Null => result = None,
            _ => return Err(Failure::bad("invalid json")),
        }
    }
    Ok(result)
}

fn validate_addresses(addresses: Vec<String>) -> Result<Vec<String>, Failure> {
    if addresses.is_empty() {
        return Err(Failure::bad("at least one address required"));
    }
    if addresses.len() > 8 {
        return Err(Failure::bad("too many addresses (max 8)"));
    }
    for address in &addresses {
        if !valid_addr_port(address) {
            return Err(Failure::bad(format!("invalid address: {address}")));
        }
    }
    Ok(addresses)
}

fn validate_hex(name: &str, value: &str, length: usize) -> Result<(), Failure> {
    if value.len() != length {
        return Err(Failure::bad(format!(
            "{name} must be {length} hex characters"
        )));
    }
    if !value.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return Err(Failure::bad(format!("{name} must be valid hex")));
    }
    Ok(())
}

fn split_host_port(address: &str) -> Option<(&str, &str)> {
    let (host, port) = address.rsplit_once(':')?;
    let host = if let Some(host) = host.strip_prefix('[') {
        host.strip_suffix(']')?
    } else if host.contains(':') {
        return None;
    } else {
        host
    };
    Some((host, port))
}

fn canonical_ip(address: &str) -> Option<String> {
    if let Ok(ip) = address.parse::<IpAddr>() {
        return Some(ip.to_canonical().to_string());
    }
    let (host, zone) = address.split_once('%')?;
    let ip = host.parse::<Ipv6Addr>().ok()?;
    if zone.is_empty() {
        return None;
    }
    Some(if let Some(ip) = ip.to_ipv4_mapped() {
        ip.to_string()
    } else {
        format!("{ip}%{zone}")
    })
}

fn valid_addr_port(address: &str) -> bool {
    let Some((host, port)) = split_host_port(address) else {
        return false;
    };
    if !port.bytes().all(|byte| byte.is_ascii_digit()) || port.parse::<u16>().is_err() {
        return false;
    }
    if address.starts_with('[') {
        host.contains(':') && canonical_ip(host).is_some()
    } else {
        host.parse::<std::net::Ipv4Addr>().is_ok()
    }
}
