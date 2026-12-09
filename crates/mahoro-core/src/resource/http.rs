//! HTTP retrieval for providers and geodata files.

use std::io::Read;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::Duration;

use base64::{Engine, engine::general_purpose::STANDARD};
use chrono::{DateTime, FixedOffset, Local, Utc};
use http_body_util::{BodyExt, Empty};
use hyper::body::Bytes;
use hyper::header::{self, HeaderMap, HeaderName, HeaderValue};
use hyper::{Request, StatusCode};
use hyper_util::rt::TokioIo;
use mahoro_common::backoff::Backoff;
use mahoro_common::metadata::{InboundType, Metadata};
use mahoro_common::structure::{DynValue, StructureDecoder};
use mahoro_outbound::adapter::BoxedStream;
use mahoro_tls::client::{TlsClient, TlsClientOptions};
use md5::{Digest, Md5};
use percent_encoding::percent_decode_str;
use sha2::Sha256;
use url::Url;

use super::ResourceFile;
use crate::cache::EtagWithHash;
use crate::config::RawConfig;
use crate::tunnel::Tunnel;

const HTTP_TIMEOUT: Duration = Duration::from_secs(20);
const GEODATA_TIMEOUT: Duration = Duration::from_secs(90);

#[derive(Default)]
pub(crate) struct HttpSettings {
    pub(crate) use_etag: bool,
    pub(crate) agent: String,
    pub(crate) tls: TlsClientOptions,
}

impl From<&RawConfig> for HttpSettings {
    fn from(config: &RawConfig) -> Self {
        Self {
            use_etag: config.etag_support,
            agent: config.global_ua.clone(),
            tls: TlsClientOptions {
                custom_ca_pems: config.tls.custom_certificates.clone(),
                ..Default::default()
            },
        }
    }
}

pub(crate) struct HttpResource {
    request: HttpRequest,
    source_url: String,
    pub(crate) file: ResourceFile,
    interval: Duration,
    refresh_attempts: AtomicU32,
}

struct HttpRequest {
    url: Url,
    proxy: String,
    headers: HeaderMap,
    limit: Option<u64>,
    kind: RequestKind,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum RequestKind {
    Resource,
    Archive,
    GeoUpdate,
    CoreUpdate,
}

enum Fetch {
    Unchanged,
    Content { bytes: Vec<u8>, etag: String },
}

enum RefreshError {
    Download(String),
    Invalid(String),
    Save(String),
}

impl RefreshError {
    fn message(self) -> String {
        match self {
            Self::Download(error) | Self::Invalid(error) | Self::Save(error) => error,
        }
    }
}

impl HttpResource {
    pub(crate) fn for_geodata(source_url: &str, file: ResourceFile) -> Result<Self, String> {
        let url = Url::parse(source_url).map_err(|error| error.to_string())?;
        if !supported(&url) {
            return Err("geodata URL must use http or https".to_owned());
        }
        Ok(Self {
            request: HttpRequest {
                url,
                proxy: String::new(),
                headers: HeaderMap::new(),
                limit: None,
                kind: RequestKind::Resource,
            },
            source_url: source_url.to_owned(),
            file,
            interval: Duration::ZERO,
            refresh_attempts: AtomicU32::new(0),
        })
    }

    pub(crate) fn for_geo_update(source_url: &str, file: ResourceFile) -> Result<Self, String> {
        let mut resource = Self::for_geodata(source_url, file)?;
        resource.request.kind = RequestKind::GeoUpdate;
        Ok(resource)
    }

    pub(crate) fn from_config(
        decoder: &StructureDecoder<'_>,
        home: &Path,
        category: &str,
    ) -> Result<Self, String> {
        let get = |key| {
            decoder
                .get_string_opt(key)
                .map(|v| v.unwrap_or_default())
                .map_err(|error| error.to_string())
        };
        let source_url = get("url")?;
        let url = Url::parse(&source_url).map_err(|error| error.to_string())?;
        if !supported(&url) {
            return Err("provider URL must use http or https".to_owned());
        }
        let path = get("path")?;
        let path = if path.is_empty() {
            let key = hex::encode(Md5::digest(source_url.as_bytes()));
            PathBuf::from(category).join(key)
        } else {
            PathBuf::from(path)
        };
        let header = match decoder.get("header") {
            None | Some(DynValue::Null) => HeaderMap::new(),
            Some(DynValue::Map(headers)) => {
                let mut result = HeaderMap::new();
                let map = StructureDecoder::new_weak(headers);
                for name in headers.keys() {
                    let code = HeaderName::from_bytes(name.as_bytes())
                        .map_err(|error| error.to_string())?;
                    let values = map
                        .get_string_slice_opt(name)
                        .map_err(|error| error.to_string())?
                        .unwrap_or_default();
                    for value in values {
                        result.append(
                            code.clone(),
                            HeaderValue::from_str(&value).map_err(|error| error.to_string())?,
                        );
                    }
                }
                result
            }
            _ => return Err("provider header must be a mapping".to_owned()),
        };
        let interval = decoder
            .get_i64_opt("interval")
            .map_err(|error| error.to_string())?
            .unwrap_or_default();
        let limit = decoder
            .get_i64_opt("size-limit")
            .map_err(|error| error.to_string())?
            .unwrap_or_default();
        Ok(Self {
            request: HttpRequest {
                url,
                proxy: get("proxy")?,
                headers: header,
                limit: u64::try_from(limit).ok().filter(|&limit| limit != 0),
                kind: RequestKind::Resource,
            },
            source_url,
            file: ResourceFile::new(home, &path)?,
            interval: Duration::from_secs(u64::try_from(interval).unwrap_or(0)),
            refresh_attempts: AtomicU32::new(0),
        })
    }

    pub(crate) fn initial_refresh_delay(
        &self,
        updated_at: Option<DateTime<FixedOffset>>,
    ) -> Option<Duration> {
        let delay = self.next_refresh_delay()?;
        let remaining = updated_at.map_or(Duration::ZERO, |updated_at| {
            let elapsed = Local::now()
                .signed_duration_since(updated_at)
                .to_std()
                .unwrap_or_default();
            self.interval.saturating_sub(elapsed)
        });
        Some(remaining.min(delay))
    }

    pub(crate) fn next_refresh_delay(&self) -> Option<Duration> {
        if self.interval.is_zero() {
            return None;
        }
        let attempts = self.refresh_attempts.load(Ordering::Relaxed);
        if attempts == 0 {
            return Some(self.interval);
        }
        let min = self.interval.min(Duration::from_secs(10));
        Some(Backoff::new(min, self.interval, false).for_attempt(attempts))
    }

    pub(crate) async fn refresh<T: Send + 'static>(
        &self,
        tunnel: Option<&Tunnel>,
        settings: &HttpSettings,
        hash: Option<[u8; 32]>,
        parse: impl FnOnce(&[u8]) -> Result<T, String> + Send + 'static,
        on_response: impl Fn(&HeaderMap) + Send + Sync,
    ) -> Result<Option<(T, [u8; 32])>, String> {
        let result = self
            .refresh_file(tunnel, settings, hash, parse, on_response)
            .await;
        // A parsed or unchanged resource resets backoff even if saving the file fails.
        match result {
            Err(RefreshError::Download(_) | RefreshError::Invalid(_)) => {
                self.refresh_attempts.fetch_add(1, Ordering::Relaxed);
            }
            Ok(_) | Err(RefreshError::Save(_)) => {
                self.refresh_attempts.store(0, Ordering::Relaxed);
            }
        }
        result.map_err(RefreshError::message)
    }

    pub(crate) async fn update_geodata(
        &self,
        tunnel: &Tunnel,
        settings: &HttpSettings,
        label: &str,
        validate: impl FnOnce(&[u8]) -> Result<(), String> + Send + 'static,
    ) -> Result<bool, String> {
        let file = self.file.clone();
        let hash = tokio::task::spawn_blocking(move || {
            file.read()
                .ok()
                .map(|(bytes, _)| Sha256::digest(&bytes).into())
        })
        .await
        .map_err(|error| error.to_string())?;
        self.refresh_file(Some(tunnel), settings, hash, validate, |_| {})
            .await
            .map(|updated| updated.is_some())
            .map_err(|error| match error {
                RefreshError::Download(error) => {
                    format!("can't download {label} database file: {error}")
                }
                RefreshError::Invalid(error) => format!("invalid {label} database file: {error}"),
                RefreshError::Save(error) => format!("can't save {label} database file: {error}"),
            })
    }

    async fn refresh_file<T: Send + 'static>(
        &self,
        tunnel: Option<&Tunnel>,
        settings: &HttpSettings,
        hash: Option<[u8; 32]>,
        parse: impl FnOnce(&[u8]) -> Result<T, String> + Send + 'static,
        on_response: impl Fn(&HeaderMap) + Send + Sync,
    ) -> Result<Option<(T, [u8; 32])>, RefreshError> {
        let cache = tunnel.and_then(Tunnel::cache).filter(|_| settings.use_etag);
        let stored =
            cache.and_then(|cache| cache.get_etag_with_hash(&self.source_url).ok().flatten());
        let etag = stored
            .as_ref()
            .filter(|stored| Some(stored.hash) == hash && !stored.etag.is_empty())
            .map(|stored| stored.etag.as_str());
        let geo_update = self.request.kind == RequestKind::GeoUpdate;
        let timeout = if tunnel.is_some() && !geo_update {
            HTTP_TIMEOUT
        } else {
            GEODATA_TIMEOUT
        };
        let output = tokio::time::timeout(
            timeout,
            self.request
                .fetch(tunnel, &settings.agent, &settings.tls, etag, &on_response),
        )
        .await
        .map_err(|_| RefreshError::Download("context deadline exceeded".to_owned()))?
        .map_err(RefreshError::Download)?;
        let file = self.file.clone();
        let Fetch::Content { bytes, etag } = output else {
            if !geo_update {
                tokio::task::spawn_blocking(move || file.touch())
                    .await
                    .map_err(|error| RefreshError::Save(error.to_string()))?;
            }
            return Ok(None);
        };
        let (content, new_hash) = tokio::task::spawn_blocking(move || {
            let new_hash = Sha256::digest(&bytes).into();
            if Some(new_hash) == hash {
                if !geo_update {
                    file.touch();
                }
                return Ok((None, new_hash));
            }
            if geo_update && bytes.is_empty() {
                return Err(RefreshError::Download("no data".to_owned()));
            }
            let content = parse(&bytes).map_err(RefreshError::Invalid)?;
            file.write(&bytes).map_err(RefreshError::Save)?;
            Ok((Some(content), new_hash))
        })
        .await
        .map_err(|error| RefreshError::Save(error.to_string()))??;
        if let Some(cache) = cache {
            let value = EtagWithHash {
                hash: new_hash,
                etag,
                updated_unix_secs: Utc::now().timestamp().max(0) as u64,
            };
            if let Err(error) = cache.set_etag_with_hash(&self.source_url, &value) {
                eprintln!(
                    "cache provider validator for {}: {error}",
                    self.file.path().display()
                );
            }
        }
        Ok(content.map(|content| (content, new_hash)))
    }
}

pub(crate) async fn download_for_updater(
    source_url: &str,
    settings: &HttpSettings,
    tunnel: &Tunnel,
) -> Result<Vec<u8>, String> {
    let url = Url::parse(source_url).map_err(|error| match error {
        url::ParseError::RelativeUrlWithoutBase => {
            format!("Get {source_url:?}: unsupported protocol scheme \"\"")
        }
        error => error.to_string(),
    })?;
    if !supported(&url) {
        return Err(format!(
            "Get {source_url:?}: unsupported protocol scheme {:?}",
            url.scheme()
        ));
    }
    let request = HttpRequest {
        url,
        proxy: String::new(),
        headers: HeaderMap::new(),
        limit: None,
        kind: RequestKind::Archive,
    };
    let result = tokio::time::timeout(
        GEODATA_TIMEOUT,
        request.fetch(Some(tunnel), &settings.agent, &settings.tls, None, &|_| {}),
    )
    .await
    .map_err(|_| "context deadline exceeded".to_owned())??;
    match result {
        Fetch::Content { bytes, .. } => Ok(bytes),
        Fetch::Unchanged => Ok(Vec::new()),
    }
}

pub(crate) async fn download_core_release_file(
    url: Url,
    tunnel: &Tunnel,
    agent: &str,
    timeout: Duration,
    limit: u64,
) -> Result<Vec<u8>, String> {
    if !supported(&url) {
        return Err("core update URL must use http or https".to_owned());
    }
    let request = HttpRequest {
        url,
        proxy: String::new(),
        headers: HeaderMap::new(),
        limit: Some(limit),
        kind: RequestKind::CoreUpdate,
    };
    let result = tokio::time::timeout(
        timeout,
        request.fetch(
            Some(tunnel),
            agent,
            &TlsClientOptions::default(),
            None,
            &|_| {},
        ),
    )
    .await
    .map_err(|_| "context deadline exceeded".to_owned())??;
    match result {
        Fetch::Content { bytes, .. } => Ok(bytes),
        Fetch::Unchanged => Err("empty core update response".to_owned()),
    }
}

impl HttpRequest {
    async fn fetch(
        &self,
        tunnel: Option<&Tunnel>,
        agent: &str,
        tls: &TlsClientOptions,
        etag: Option<&str>,
        on_response: &(impl Fn(&HeaderMap) + Sync),
    ) -> Result<Fetch, String> {
        let mut url = self.url.clone();
        let mut headers = self.headers.clone();
        if !headers.contains_key(header::USER_AGENT) && !agent.is_empty() {
            headers.insert(
                header::USER_AGENT,
                HeaderValue::from_str(agent).map_err(|error| error.to_string())?,
            );
        }
        let conditional = etag.and_then(|value| HeaderValue::from_str(value).ok());
        if let Some(value) = &conditional {
            headers.insert(header::IF_NONE_MATCH, value.clone());
        }
        let decompress =
            !headers.contains_key(header::ACCEPT_ENCODING) && !headers.contains_key(header::RANGE);
        if decompress {
            headers.insert(header::ACCEPT_ENCODING, HeaderValue::from_static("gzip"));
        }
        headers.insert(header::CONNECTION, HeaderValue::from_static("close"));
        for _ in 0..10 {
            let mut request =
                Request::get(&url[url::Position::BeforePath..url::Position::AfterQuery])
                    .body(Empty::<Bytes>::new())
                    .map_err(|error| error.to_string())?;
            request.headers_mut().clone_from(&headers);
            let authority = &url[url::Position::BeforeHost..url::Position::AfterPort];
            request.headers_mut().insert(
                header::HOST,
                HeaderValue::from_str(authority).map_err(|error| error.to_string())?,
            );
            if !url.username().is_empty() || url.password().is_some() {
                let user = percent_decode_str(url.username()).decode_utf8_lossy();
                let password =
                    percent_decode_str(url.password().unwrap_or_default()).decode_utf8_lossy();
                let credentials = STANDARD.encode(format!("{user}:{password}"));
                request.headers_mut().insert(
                    header::AUTHORIZATION,
                    HeaderValue::from_str(&format!("Basic {credentials}"))
                        .map_err(|error| error.to_string())?,
                );
            }
            let stream = self.connect(&url, tunnel, tls).await?;
            let (mut sender, connection) =
                hyper::client::conn::http1::handshake(TokioIo::new(stream))
                    .await
                    .map_err(|error| error.to_string())?;
            let task = ConnectionTask(tokio::spawn(connection));
            let response = sender
                .send_request(request)
                .await
                .map_err(|error| error.to_string())?;
            let status = response.status();
            if matches!(status.as_u16(), 301 | 302 | 303 | 307 | 308)
                && let Some(location) = response.headers().get(header::LOCATION)
            {
                let location = location.to_str().map_err(|error| error.to_string())?;
                let next = url.join(location).map_err(|error| error.to_string())?;
                if !supported(&next) {
                    return Err("provider redirect must use http or https".to_owned());
                }
                if self.kind == RequestKind::CoreUpdate
                    && self.url.scheme() == "https"
                    && next.scheme() != "https"
                {
                    return Err("core update redirect must use HTTPS".to_owned());
                }
                if next.origin() != url.origin() {
                    headers.remove(header::AUTHORIZATION);
                    headers.remove(header::COOKIE);
                    headers.remove("proxy-authorization");
                }
                url = next;
                continue;
            }
            on_response(response.headers());
            if status == StatusCode::NOT_MODIFIED && conditional.is_some() {
                return Ok(Fetch::Unchanged);
            }
            if self.kind != RequestKind::Archive && !status.is_success() {
                return Err(format!(
                    "{} {}",
                    status.as_u16(),
                    status.canonical_reason().unwrap_or("")
                ));
            }
            let etag = response
                .headers()
                .get(header::ETAG)
                .and_then(|value| value.to_str().ok())
                .unwrap_or_default()
                .to_owned();
            let gzip = decompress
                && response
                    .headers()
                    .get(header::CONTENT_ENCODING)
                    .is_some_and(|value| value.as_bytes().eq_ignore_ascii_case(b"gzip"));
            let core_update = self.kind == RequestKind::CoreUpdate;
            let wire_limit = if gzip && !core_update {
                None
            } else {
                self.limit
            };
            let mut bytes = read_body(response.into_body(), wire_limit).await?;
            drop(task);
            if core_update {
                ensure_download_limit(&bytes, self.limit)?;
            }
            if gzip {
                let bound = self.limit.unwrap_or(u64::MAX);
                bytes = tokio::task::spawn_blocking(move || {
                    let mut decoded = Vec::new();
                    flate2::read::MultiGzDecoder::new(&bytes[..])
                        .take(bound)
                        .read_to_end(&mut decoded)?;
                    Ok::<_, std::io::Error>(decoded)
                })
                .await
                .map_err(|error| error.to_string())?
                .map_err(|error| error.to_string())?;
            }
            if gzip && core_update {
                ensure_download_limit(&bytes, self.limit)?;
            }
            return Ok(Fetch::Content { bytes, etag });
        }
        Err("stopped after 10 redirects".to_owned())
    }

    async fn connect(
        &self,
        url: &Url,
        tunnel: Option<&Tunnel>,
        tls: &TlsClientOptions,
    ) -> Result<BoxedStream, String> {
        let host = url
            .host_str()
            .ok_or("provider URL has no host")?
            .trim_matches(['[', ']']);
        let port = url
            .port_or_known_default()
            .ok_or("provider URL has no port")?;
        let direct = || async {
            tokio::net::TcpStream::connect((host, port))
                .await
                .map(|stream| Box::new(stream) as BoxedStream)
                .map_err(|error| error.to_string())
        };
        let outbound = if let Some(tunnel) = tunnel {
            let dst_ip = host.parse::<IpAddr>().ok();
            let mut metadata = Metadata {
                inbound_type: InboundType::Inner,
                dst_ip,
                dst_port: port,
                host: if dst_ip.is_none() {
                    host.to_owned()
                } else {
                    String::new()
                },
                ..Default::default()
            };
            let adapter = if self.proxy.is_empty() {
                tunnel.match_proxy(&mut metadata).await.adapter
            } else {
                tunnel
                    .get_proxy(&self.proxy)
                    .ok_or_else(|| format!("proxy [{}] not found", self.proxy))?
            };
            match adapter.dial_tcp(&metadata, &tunnel.dial_context()).await {
                Ok(stream) => stream,
                Err(_) if self.kind != RequestKind::Resource => direct().await?,
                Err(error) => return Err(error.to_string()),
            }
        } else {
            direct().await?
        };
        if url.scheme() == "https" {
            let client = TlsClient::new(tls).map_err(|error| error.to_string())?;
            let stream = client
                .connect(outbound, host)
                .await
                .map_err(|error| error.to_string())?;
            Ok(Box::new(stream))
        } else {
            Ok(outbound)
        }
    }
}

fn ensure_download_limit(bytes: &[u8], limit: Option<u64>) -> Result<(), String> {
    if let Some(limit) = limit
        && bytes.len() as u64 >= limit
    {
        return Err(format!("attempted to read more than {limit} bytes"));
    }
    Ok(())
}

fn supported(url: &Url) -> bool {
    matches!(url.scheme(), "http" | "https") && url.has_host()
}

async fn read_body(mut body: hyper::body::Incoming, limit: Option<u64>) -> Result<Vec<u8>, String> {
    let mut remaining = limit.unwrap_or(u64::MAX);
    let mut bytes = Vec::new();
    while remaining > 0 {
        let Some(frame) = body.frame().await else {
            break;
        };
        let frame = frame.map_err(|error| error.to_string())?;
        if let Ok(data) = frame.into_data() {
            let len = (data.len() as u64).min(remaining);
            bytes.extend_from_slice(&data[..len as usize]);
            remaining -= len;
        }
    }
    Ok(bytes)
}

struct ConnectionTask(tokio::task::JoinHandle<Result<(), hyper::Error>>);

impl Drop for ConnectionTask {
    fn drop(&mut self) {
        self.0.abort();
    }
}
