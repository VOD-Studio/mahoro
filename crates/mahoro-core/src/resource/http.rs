//! HTTP retrieval for providers and geodata files.

use std::borrow::Cow;
use std::collections::HashMap;
use std::io::{self, Read};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use base64::{Engine, engine::general_purpose::STANDARD};
use http_body_util::{BodyExt, Empty};
use hyper::body::{Body, Buf, Bytes, Incoming};
use hyper::client::conn::http1;
use hyper::ext::ReasonPhrase;
use hyper::header::{self, HeaderMap, HeaderName, HeaderValue};
use hyper::{Request, Response, StatusCode};
use hyper_util::rt::TokioIo;
use mahoro_common::backoff::Backoff;
use mahoro_common::structure::{DynValue, StructureDecoder};
use mahoro_dns::resolver::lookup_system_host;
use mahoro_net::dialer::Dialer;
use mahoro_outbound::adapter::BoxedStream;
use mahoro_tls::ca::{build_root_store, global_trust_roots};
use mahoro_tls::client::TlsClient;
use md5::{Digest, Md5};
use percent_encoding::percent_decode_str;
use sha2::Sha256;
use time::{OffsetDateTime, Timestamp};
use tokio::sync::mpsc;
use url::{Origin, Url};

use super::{MAX_RESOURCE_BYTES, PROVIDER_LOAD_CONCURRENCY, ResourceFile};
use crate::cache::EtagWithHash;
use crate::config::RawConfig;
use crate::inner;
#[cfg(feature = "mitm-script")]
use crate::script::MitmAssetPolicy;
use crate::tunnel::Tunnel;

const HTTP_TIMEOUT: Duration = Duration::from_secs(20);
const GEODATA_TIMEOUT: Duration = Duration::from_secs(90);
const TLS_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
const MAX_REDIRECT_BODY: usize = 2 * 1024;
const MAX_PROVIDER_HEADERS: usize = 1024;
// Shared by startup, scheduled and controller-initiated downloads. Waiting for
// admission is included in the request timeout, including through redirects.
static DOWNLOADS: tokio::sync::Semaphore =
    tokio::sync::Semaphore::const_new(PROVIDER_LOAD_CONCURRENCY);

#[derive(Default)]
pub(crate) struct HttpSettings {
    pub(crate) use_etag: bool,
    pub(crate) agent: String,
    tls_certificates: Vec<String>,
}

impl From<&RawConfig> for HttpSettings {
    fn from(config: &RawConfig) -> Self {
        Self {
            use_etag: config.etag_support,
            agent: config.global_ua.clone(),
            tls_certificates: config.tls.custom_certificates.clone(),
        }
    }
}

pub(crate) struct HttpResource {
    request: HttpRequest,
    source_url: String,
    target: OnceLock<Result<Url, String>>,
    #[cfg(feature = "embed")]
    provider_name: String,
    pub(crate) file: ResourceFile,
    interval: Duration,
    refresh_attempts: AtomicU32,
}

struct HttpRequest {
    proxy: String,
    headers: HeaderMap,
    limit: Option<u64>,
    kind: RequestKind,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum RequestKind {
    Resource,
    GeoUpdate,
    CoreUpdate,
}

enum Fetch {
    Unchanged,
    Content { bytes: Vec<u8>, etag: String },
}

pub(crate) struct Prepared<T> {
    pub(crate) content: T,
    pub(crate) hash: [u8; 32],
    pub(crate) file: super::StagedFile,
}

impl<T> Prepared<T> {
    fn stage(
        file: &ResourceFile,
        bytes: &[u8],
        hash: [u8; 32],
        parse: impl FnOnce(&[u8]) -> Result<T, String>,
    ) -> Result<Self, RefreshError> {
        let content = parse(bytes).map_err(RefreshError::Invalid)?;
        let file = file.stage(bytes).map_err(RefreshError::Save)?;
        Ok(Self {
            content,
            hash,
            file,
        })
    }
}

#[cfg(feature = "embed")]
pub(crate) async fn prepare_replacement<T: Send + 'static>(
    file: &ResourceFile,
    bytes: Vec<u8>,
    previous: Option<[u8; 32]>,
    parse: impl FnOnce(&[u8]) -> Result<T, String> + Send + 'static,
) -> Result<Option<Prepared<T>>, String> {
    let file = file.clone();
    // 即使运行中的内容没变，也要能用手动导入修复已丢失或损坏的缓存。
    let update = tokio::task::spawn_blocking(move || {
        let hash = Sha256::digest(&bytes).into();
        Prepared::stage(&file, &bytes, hash, |bytes| {
            (previous != Some(hash)).then(|| parse(bytes)).transpose()
        })
        .map_err(RefreshError::message)
    })
    .await
    .map_err(|error| error.to_string())??;
    let Prepared {
        content,
        hash,
        file,
    } = update;
    match content {
        Some(content) => Ok(Some(Prepared {
            content,
            hash,
            file,
        })),
        None => {
            file.commit()?;
            Ok(None)
        }
    }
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
            target: OnceLock::from(Ok(url)),
            request: HttpRequest {
                proxy: String::new(),
                headers: HeaderMap::new(),
                #[cfg(feature = "embed")]
                limit: Some(crate::geo_runtime::MAX_GEO_BYTES as u64 + 1),
                #[cfg(not(feature = "embed"))]
                limit: None,
                kind: RequestKind::Resource,
            },
            source_url: source_url.to_owned(),
            #[cfg(feature = "embed")]
            provider_name: String::new(),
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
        _name: &str,
    ) -> Result<Self, String> {
        let get = |key| {
            decoder
                .get_string_opt(key)
                .map(|v| v.unwrap_or_default())
                .map_err(|error| error.to_string())
        };
        let source_url = get("url")?;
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
                        // Leave room for Host, authentication and redirect headers.
                        if result.len() >= MAX_PROVIDER_HEADERS {
                            return Err(format!("provider exceeds {MAX_PROVIDER_HEADERS} headers"));
                        }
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
            target: OnceLock::new(),
            request: HttpRequest {
                proxy: get("proxy")?,
                headers: header,
                limit: u64::try_from(limit).ok().filter(|&limit| limit != 0),
                kind: RequestKind::Resource,
            },
            source_url,
            #[cfg(feature = "embed")]
            provider_name: _name.to_owned(),
            file: ResourceFile::new(home, &path)?,
            interval: Duration::from_secs(u64::try_from(interval).unwrap_or(0)),
            refresh_attempts: AtomicU32::new(0),
        })
    }

    #[cfg(feature = "embed")]
    pub(crate) fn interval(&self) -> Duration {
        self.interval
    }

    #[cfg(feature = "embed")]
    pub(crate) fn check_limit(&self, bytes: &[u8]) -> Result<(), String> {
        ensure_download_limit(bytes, self.request.limit)
    }

    #[cfg(feature = "embed")]
    pub(crate) fn source_key(&self, settings: &HttpSettings) -> String {
        // 请求头按名称排序，保留同名值的先后顺序。每个字段带长度，凭据只进入摘要。
        let mut digest = Sha256::new();
        let mut add = |field: &[u8]| {
            digest.update((field.len() as u64).to_be_bytes());
            digest.update(field);
        };
        add(self.provider_name.as_bytes());
        add(self.source_url.as_bytes());
        add(self.file.path().as_os_str().as_encoded_bytes());
        add(self.request.proxy.as_bytes());
        let headers = &self.request.headers;
        add(headers
            .get(header::USER_AGENT)
            .filter(|v| !v.is_empty())
            .map_or(settings.agent.as_bytes(), HeaderValue::as_bytes));
        let mut names: Vec<_> = headers.keys().collect();
        names.sort_unstable_by_key(|name| name.as_str());
        for name in names {
            for value in headers.get_all(name) {
                add(name.as_str().as_bytes());
                add(value.as_bytes());
            }
        }
        format!("embed:{}", hex::encode(digest.finalize()))
    }

    pub(crate) fn reset_backoff(&self) {
        self.refresh_attempts.store(0, Ordering::Relaxed);
    }

    pub(crate) fn initial_refresh_delay(
        &self,
        updated_at: Option<OffsetDateTime>,
    ) -> Option<(Duration, bool)> {
        let delay = self.next_refresh_delay()?;
        // 后台初始化已尝试过一次的缺失或过期缓存，直接进入退避，不能立即再拉。
        if cfg!(feature = "embed") && self.refresh_attempts.load(Ordering::Relaxed) != 0 {
            return Some((delay, false));
        }
        let elapsed = updated_at
            .map(|stamp| Duration::try_from(OffsetDateTime::now_utc() - stamp).unwrap_or_default());
        let remaining = elapsed.map_or(
            if cfg!(feature = "embed") {
                delay
            } else {
                Duration::ZERO
            },
            |elapsed| self.interval.saturating_sub(elapsed),
        );
        Some((
            remaining.min(delay),
            elapsed.is_some_and(|elapsed| elapsed > self.interval),
        ))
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
        tunnel: Option<&Arc<Tunnel>>,
        settings: &HttpSettings,
        hash: Option<[u8; 32]>,
        parse: impl FnOnce(&[u8]) -> Result<T, String> + Send + 'static,
        on_response: impl Fn(&HeaderMap) + Send + Sync,
    ) -> Result<Option<Prepared<T>>, String> {
        let result = self
            .refresh_file(tunnel, settings, hash, parse, on_response)
            .await;
        // A parsed or unchanged resource resets backoff even if saving the file fails.
        match result {
            Err(RefreshError::Download(_) | RefreshError::Invalid(_)) => {
                self.refresh_attempts.fetch_add(1, Ordering::Relaxed);
            }
            Ok(_) | Err(RefreshError::Save(_)) => {
                self.reset_backoff();
            }
        }
        result.map_err(RefreshError::message)
    }

    pub(crate) async fn update_geodata<T: Send + 'static>(
        &self,
        tunnel: &Arc<Tunnel>,
        settings: &HttpSettings,
        label: &str,
        validate: impl FnOnce(&[u8]) -> Result<T, String> + Send + 'static,
    ) -> Result<Option<T>, String> {
        let file = self.file.clone();
        let hash = tokio::task::spawn_blocking(move || file.digest())
            .await
            .map_err(|error| error.to_string())??;
        self.refresh_file(Some(tunnel), settings, hash, validate, |_| {})
            .await
            .and_then(|updated| {
                let Some(update) = updated else {
                    return Ok(None);
                };
                update.file.commit().map_err(RefreshError::Save)?;
                Ok(Some(update.content))
            })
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
        tunnel: Option<&Arc<Tunnel>>,
        settings: &HttpSettings,
        hash: Option<[u8; 32]>,
        parse: impl FnOnce(&[u8]) -> Result<T, String> + Send + 'static,
        on_response: impl Fn(&HeaderMap) + Send + Sync,
    ) -> Result<Option<Prepared<T>>, RefreshError> {
        // Mihomo can serve a cached file or fallback payload without a usable
        // provider URL. Only a download needs a target, before any I/O or permit.
        let target = self
            .target
            .get_or_init(|| provider_url(&self.source_url))
            .as_ref()
            .map_err(|error| RefreshError::Download(error.clone()))?;
        let cache = tunnel
            .and_then(|tunnel| tunnel.cache())
            .filter(|_| settings.use_etag);
        #[cfg(feature = "embed")]
        let key = cache.map(|_| self.source_key(settings));
        #[cfg(not(feature = "embed"))]
        let key = cache.map(|_| self.source_url.clone());
        let stored = cache.zip(key.as_deref()).and_then(|(cache, key)| {
            cache.get_etag_with_hash(key).unwrap_or_else(|error| {
                eprintln!("read provider validator: {error}");
                None
            })
        });
        let geo_update = self.request.kind == RequestKind::GeoUpdate;
        let mut etag = stored
            .as_ref()
            .filter(|stored| Some(stored.hash) == hash && !stored.etag.is_empty())
            .map(|stored| stored.etag.as_str());
        // A live snapshot alone is not a usable on-disk cache after restart.
        // Never ask for a 304 if the corresponding bytes are no longer there.
        if etag.is_some() && !geo_update {
            let file = self.file.clone();
            let disk = tokio::task::spawn_blocking(move || file.digest())
                .await
                .map_err(|error| RefreshError::Save(error.to_string()))?
                .map_err(RefreshError::Save)?;
            if disk != hash {
                etag = None;
            }
        }
        let timeout = if tunnel.is_some() && !geo_update {
            HTTP_TIMEOUT
        } else {
            GEODATA_TIMEOUT
        };
        let output = tokio::time::timeout(
            timeout,
            self.request.fetch(
                target,
                tunnel,
                &settings.agent,
                &settings.tls_certificates,
                etag,
                &on_response,
            ),
        )
        .await
        .map_err(|_| RefreshError::Download("context deadline exceeded".to_owned()))?
        .map_err(RefreshError::Download)?;
        let file = self.file.clone();
        let Fetch::Content { bytes, etag } = output else {
            if !geo_update {
                tokio::task::spawn_blocking(move || file.touch())
                    .await
                    .map_err(|error| RefreshError::Save(error.to_string()))?
                    .map_err(RefreshError::Save)?;
            }
            return Ok(None);
        };
        let cache = cache.cloned().zip(key);
        let (update, repair) = tokio::task::spawn_blocking(move || {
            let new_hash = Sha256::digest(&bytes).into();
            if geo_update && bytes.is_empty() {
                return Err(RefreshError::Download("no data".to_owned()));
            }
            // The validator belongs to the response bytes, not to this parser.
            // Other providers with the same URL and content hash can reuse it.
            if let Some((cache, source_url)) = cache {
                let value = EtagWithHash {
                    hash: new_hash,
                    etag,
                    updated_unix_secs: Timestamp::now().as_seconds().max(0) as u64,
                };
                if let Err(error) = cache.set_etag_with_hash(&source_url, &value) {
                    eprintln!(
                        "cache provider validator for {}: {error}",
                        file.path().display()
                    );
                }
            }
            if Some(new_hash) == hash {
                if !geo_update {
                    if file.digest().map_err(RefreshError::Save)? != hash {
                        return Ok((None, Some(file.stage(&bytes).map_err(RefreshError::Save)?)));
                    }
                    file.touch().map_err(RefreshError::Save)?;
                }
                return Ok((None, None));
            }
            Ok((Some(Prepared::stage(&file, &bytes, new_hash, parse)?), None))
        })
        .await
        .map_err(|error| RefreshError::Save(error.to_string()))??;
        // A cancelled generation may finish staging, but must never publish.
        if let Some(repair) = repair {
            repair.commit().map_err(RefreshError::Save)?;
        }
        Ok(update)
    }
}

pub(crate) async fn download_for_updater(
    source_url: &str,
    settings: &HttpSettings,
    tunnel: &Arc<Tunnel>,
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
        proxy: String::new(),
        headers: HeaderMap::new(),
        limit: None,
        kind: RequestKind::Resource,
    };
    let result = tokio::time::timeout(
        GEODATA_TIMEOUT,
        request.fetch(
            &url,
            Some(tunnel),
            &settings.agent,
            &settings.tls_certificates,
            None,
            &|_| {},
        ),
    )
    .await
    .map_err(|_| "context deadline exceeded".to_owned())??;
    match result {
        Fetch::Content { bytes, .. } => Ok(bytes),
        Fetch::Unchanged => Ok(Vec::new()),
    }
}

#[cfg(feature = "mitm-script")]
pub(crate) struct MitmAssetLoader<'a> {
    pub(crate) tunnel: &'a Arc<Tunnel>,
    pub(crate) raw: &'a RawConfig,
    pub(crate) cache: Option<&'a Arc<crate::cache::CacheStore>>,
    pub(crate) policy: MitmAssetPolicy<'a>,
}

#[cfg(feature = "mitm-script")]
impl MitmAssetLoader<'_> {
    pub(crate) async fn fetch(
        &self,
        source_url: &str,
        cache_path: &Path,
        expected_sha256: Option<&str>,
        max_bytes: u64,
    ) -> Result<(Vec<u8>, String), String> {
        use tokio::time::Instant;

        let url = Url::parse(source_url)
            .map_err(|error| format!("invalid URL {source_url:?}: {error}"))?;
        if !supported(&url) {
            return Err(format!(
                "unsupported protocol scheme {:?} for {source_url:?}",
                url.scheme()
            ));
        }

        let refresh =
            matches!(self.policy, MitmAssetPolicy::Refresh(target) if target.trim() == source_url);
        let entry = self
            .cache
            .filter(|_| !refresh)
            .and_then(|c| c.get_etag_with_hash(source_url).ok().flatten());
        let validator = entry
            .as_ref()
            .filter(|e| self.raw.etag_support && !e.etag.is_empty());
        let read_cache = || read_mitm_asset(cache_path, max_bytes, expected_sha256, entry.as_ref());
        let check_first =
            validator.is_some() || matches!(self.policy, MitmAssetPolicy::PreferCache { .. });
        let cached = if check_first {
            read_cache().await
        } else {
            None
        };
        let mut deadline = Instant::now() + HTTP_TIMEOUT;
        if let MitmAssetPolicy::PreferCache { deadline: end } = self.policy {
            if let Some((bytes, hash)) = cached {
                return Ok((bytes, hex::encode(hash)));
            }
            if end <= Instant::now() {
                return Err(format!("fetch {source_url:?}: timed out"));
            }
            deadline = deadline.min(end);
        }
        let etag = validator
            .filter(|e| cached.as_ref().is_some_and(|(_, hash)| *hash == e.hash))
            .map(|e| e.etag.as_str());

        // 多读一个字节，区分恰好达到上限与被截断的正文（包括 gzip 解压后）。
        let request = HttpRequest {
            proxy: String::new(),
            headers: HeaderMap::new(),
            limit: Some(max_bytes.saturating_add(1)),
            kind: RequestKind::Resource,
        };
        let fetched = tokio::time::timeout_at(
            deadline,
            request.fetch(
                &url,
                Some(self.tunnel),
                &self.raw.global_ua,
                &self.raw.tls.custom_certificates,
                etag,
                &|_| {},
            ),
        )
        .await
        .map_err(|_| "timed out".to_owned())
        .and_then(|result| result);

        let (bytes, etag) = match fetched {
            Ok(Fetch::Content { bytes, etag }) => (bytes, etag),
            Ok(Fetch::Unchanged) => {
                let (bytes, hash) = cached.ok_or_else(|| {
                    format!("fetch {source_url:?}: 304 Not Modified without local cache")
                })?;
                return Ok((bytes, hex::encode(hash)));
            }
            Err(err) => {
                let fallback = if refresh || check_first {
                    cached
                } else {
                    read_cache().await
                };
                if let Some((bytes, hash)) = fallback {
                    eprintln!("asset fetch failed; using cached {}", cache_path.display());
                    return Ok((bytes, hex::encode(hash)));
                }
                return Err(format!("fetch {source_url:?}: {err}"));
            }
        };
        if bytes.len() as u64 > max_bytes {
            return Err(format!(
                "fetch {source_url:?}: asset exceeds {max_bytes} bytes"
            ));
        }
        let hash: [u8; 32] = Sha256::digest(&bytes).into();
        let actual = hex::encode(hash);
        verify_sha256(source_url, &actual, expected_sha256)?;
        let bytes = persist_mitm_asset(cache_path, bytes).await?;
        // ETag 只控制条件请求；没有 ETag 时也要记住 URL 与内容的对应关系。
        if let Some(cache) = self.cache {
            let metadata = EtagWithHash {
                etag,
                hash,
                updated_unix_secs: u64::try_from(Timestamp::now().as_seconds()).unwrap_or(0),
            };
            if let Err(error) = cache.set_etag_with_hash(source_url, &metadata) {
                eprintln!(
                    "cache asset validator for {}: {error}",
                    cache_path.display()
                );
            }
        }
        Ok((bytes, actual))
    }
}

// Downloads are shared by source, but cold starts look up each rule by name.
// Reuse an identical file without rewriting it, even on a read-only cache hit.
#[cfg(feature = "mitm-script")]
pub(crate) async fn cache_script_alias(
    path: &Path,
    code: &str,
    digest: &str,
) -> Result<Vec<u8>, String> {
    if let Some((bytes, _)) = read_mitm_asset(path, code.len() as u64, Some(digest), None).await {
        return Ok(bytes);
    }
    persist_mitm_asset(path, code.as_bytes().to_vec()).await
}

#[cfg(feature = "mitm-script")]
async fn persist_mitm_asset(cache_path: &Path, bytes: Vec<u8>) -> Result<Vec<u8>, String> {
    let path = cache_path.to_owned();
    let (temporary, bytes) = tokio::task::spawn_blocking(move || {
        stage_asset(&path, &bytes).map(|temporary| (temporary, bytes))
    })
    .await
    .map_err(|error| error.to_string())??;
    temporary
        .persist(cache_path)
        .map_err(|error| format!("persist {}: {error}", cache_path.display()))?;
    Ok(bytes)
}

#[cfg(feature = "mitm-script")]
async fn read_mitm_asset(
    path: &Path,
    max_bytes: u64,
    pin: Option<&str>,
    entry: Option<&EtagWithHash>,
) -> Option<(Vec<u8>, [u8; 32])> {
    // 缓存文件按名称存放，换源或同名冲突时不能执行另一来源的脚本。
    let expected = match pin {
        Some(pin) => <[u8; 32] as hex::FromHex>::from_hex(pin).ok()?,
        None => entry?.hash,
    };
    let path = path.to_owned();
    tokio::task::spawn_blocking(move || {
        let file = std::fs::File::open(path).ok()?;
        let mut bytes = Vec::new();
        file.take(max_bytes.saturating_add(1))
            .read_to_end(&mut bytes)
            .ok()?;
        if bytes.len() as u64 > max_bytes || Sha256::digest(&bytes)[..] != expected {
            return None;
        }
        Some((bytes, expected))
    })
    .await
    .ok()?
}

#[cfg(feature = "mitm-script")]
fn verify_sha256(source_url: &str, actual: &str, expected: Option<&str>) -> Result<(), String> {
    if let Some(pin) = expected
        && !actual.eq_ignore_ascii_case(pin)
    {
        return Err(format!(
            "integrity mismatch for {source_url:?}: expected sha256 {pin}, got {actual}"
        ));
    }
    Ok(())
}

#[cfg(feature = "mitm-script")]
fn stage_asset(dest: &Path, bytes: &[u8]) -> Result<tempfile::NamedTempFile, String> {
    use std::io::Write;

    let parent = dest
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    std::fs::create_dir_all(parent)
        .map_err(|error| format!("create cache dir {}: {error}", parent.display()))?;
    let mut file = tempfile::NamedTempFile::new_in(parent)
        .map_err(|error| format!("stage {}: {error}", dest.display()))?;
    file.write_all(bytes)
        .and_then(|()| file.as_file().sync_all())
        .map_err(|error| format!("write {}: {error}", dest.display()))?;
    Ok(file)
}

pub(crate) async fn download_core_release_file(
    url: Url,
    tunnel: &Arc<Tunnel>,
    agent: &str,
    timeout: Duration,
    limit: u64,
) -> Result<Vec<u8>, String> {
    if !supported(&url) {
        return Err("core update URL must use http or https".to_owned());
    }
    let request = HttpRequest {
        proxy: String::new(),
        headers: HeaderMap::new(),
        limit: Some(limit),
        kind: RequestKind::CoreUpdate,
    };
    let result = tokio::time::timeout(
        timeout,
        request.fetch(&url, Some(tunnel), agent, &[], None, &|_| {}),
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
        initial: &Url,
        tunnel: Option<&Arc<Tunnel>>,
        agent: &str,
        certificates: &[String],
        etag: Option<&str>,
        on_response: &(impl Fn(&HeaderMap) + Sync),
    ) -> Result<Fetch, String> {
        let _permit = DOWNLOADS
            .acquire()
            .await
            .map_err(|error| error.to_string())?;
        let mut url = Cow::Borrowed(initial);
        let mut headers = self.headers.clone();
        let user_agent = headers.remove(header::USER_AGENT);
        if let Some(agent) = user_agent.filter(|value| !value.is_empty()) {
            headers.insert(header::USER_AGENT, agent);
        } else if !agent.is_empty() {
            headers.insert(
                header::USER_AGENT,
                HeaderValue::from_str(agent).map_err(|error| error.to_string())?,
            );
        }
        if let Some(credentials) = basic_auth(&url)? {
            headers.insert(header::AUTHORIZATION, credentials);
        }
        let conditional = etag.and_then(|value| HeaderValue::from_str(value).ok());
        if let Some(value) = &conditional {
            headers.insert(header::IF_NONE_MATCH, value.clone());
        }
        let decompress = header_empty(&headers, header::ACCEPT_ENCODING)
            && header_empty(&headers, header::RANGE);
        if decompress {
            headers.append(header::ACCEPT_ENCODING, HeaderValue::from_static("gzip"));
        }
        if cfg!(target_os = "android") && header_empty(&headers, header::CONNECTION) {
            headers.insert(header::CONNECTION, HeaderValue::from_static("close"));
        }
        let mut idle = HashMap::new();
        let mut referer = None;
        let mut client = None;
        for hop in 1..=10 {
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
            if header_empty(request.headers(), header::AUTHORIZATION)
                && let Some(credentials) = basic_auth(&url)?
            {
                request
                    .headers_mut()
                    .insert(header::AUTHORIZATION, credentials);
            }
            if let Some(value) = referer.take() {
                request.headers_mut().insert(header::REFERER, value);
            }
            let (response, connection) = self
                .send(&url, request, tunnel, certificates, &mut client, &mut idle)
                .await?;
            let status = response.status();
            if matches!(status.as_u16(), 301 | 302 | 303 | 307 | 308)
                && let Some(location) = response.headers().get(header::LOCATION)
                && !location.is_empty()
            {
                let location = location.to_str().map_err(|error| error.to_string())?;
                let next = url.join(location).map_err(|error| error.to_string())?;
                if !supported(&next) {
                    return Err("provider redirect must use http or https".to_owned());
                }
                if self.kind == RequestKind::CoreUpdate
                    && initial.scheme() == "https"
                    && next.scheme() != "https"
                {
                    return Err("core update redirect must use HTTPS".to_owned());
                }
                if !redirect_can_forward_credentials(initial, &next) {
                    for name in [
                        header::AUTHORIZATION,
                        header::WWW_AUTHENTICATE,
                        header::COOKIE,
                        HeaderName::from_static("cookie2"),
                        header::PROXY_AUTHORIZATION,
                        header::PROXY_AUTHENTICATE,
                    ] {
                        headers.remove(name);
                    }
                }
                if hop == 10 {
                    return Err(format!("Get {location:?}: stopped after 10 redirects"));
                }
                referer = redirect_referer(&url, &next, &headers)?;
                if !cfg!(target_os = "android")
                    && drain_redirect(response.into_body()).await
                    && !connection.sender.is_closed()
                {
                    idle.insert(url.origin(), connection);
                }
                url = Cow::Owned(next);
                continue;
            }
            on_response(response.headers());
            if status == StatusCode::NOT_MODIFIED && conditional.is_some() {
                return Ok(Fetch::Unchanged);
            }
            if !status.is_success() {
                let reason = response.extensions().get::<ReasonPhrase>().map_or_else(
                    || status.canonical_reason().unwrap_or_default().into(),
                    |reason| String::from_utf8_lossy(reason.as_bytes()),
                );
                return Err(format!("{} {}", status.as_u16(), reason));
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
            let bytes = download_body(
                response.into_body(),
                gzip,
                self.limit,
                self.kind == RequestKind::CoreUpdate,
                MAX_RESOURCE_BYTES,
            )
            .await?;
            return Ok(Fetch::Content { bytes, etag });
        }
        Err("stopped after 10 redirects".to_owned())
    }

    async fn send(
        &self,
        url: &Url,
        mut request: Request<Empty<Bytes>>,
        tunnel: Option<&Arc<Tunnel>>,
        certificates: &[String],
        tls_client: &mut Option<TlsClient>,
        idle: &mut HashMap<Origin, HttpConnection>,
    ) -> Result<(Response<hyper::body::Incoming>, HttpConnection), String> {
        if let Some(mut connection) = idle.remove(&url.origin())
            && connection.sender.ready().await.is_ok()
        {
            match connection.sender.try_send_request(request).await {
                Ok(response) => return Ok((response, connection)),
                Err(mut error) => {
                    request = error
                        .take_message()
                        .ok_or_else(|| error.into_error().to_string())?;
                }
            }
        }
        let stream = self.connect(url, tunnel, certificates, tls_client).await?;
        let (sender, connection) = http1::Builder::new()
            .title_case_headers(true)
            .handshake(TokioIo::new(stream))
            .await
            .map_err(|error| error.to_string())?;
        let mut connection = HttpConnection {
            sender,
            driver: tokio::spawn(connection),
        };
        let response = connection
            .sender
            .send_request(request)
            .await
            .map_err(|error| error.to_string());
        Ok((response?, connection))
    }

    async fn connect(
        &self,
        url: &Url,
        tunnel: Option<&Arc<Tunnel>>,
        certificates: &[String],
        tls_client: &mut Option<TlsClient>,
    ) -> Result<BoxedStream, String> {
        let host = url
            .host_str()
            .ok_or("provider URL has no host")?
            .trim_matches(['[', ']']);
        let port = url
            .port_or_known_default()
            .ok_or("provider URL has no port")?;
        let outbound: BoxedStream = if let Some(tunnel) = tunnel {
            #[cfg(feature = "embed")]
            {
                // 让请求自身持有拨号 Future；超时会直接释放预拨号，不留下独立的管道中继。
                inner::dial_tcp(tunnel, host, port, &self.proxy)
                    .await
                    .map_err(|error| error.to_string())?
            }
            #[cfg(not(feature = "embed"))]
            {
                Box::new(inner::connect_tcp(tunnel, host, port, &self.proxy))
            }
        } else {
            // 首次加载 Geo 时还没有 Tunnel，每个候选地址和重定向仍须经过宿主保护。
            let dialer = Dialer::default().with_tcp_concurrent(false);
            let stream = if let Ok(ip) = host.parse::<std::net::IpAddr>() {
                dialer.dial_tcp((ip, port).into(), None).await
            } else {
                let addrs = lookup_system_host(host, port, true)
                    .await
                    .map_err(|error| error.to_string())?;
                dialer.dial_tcp_concurrent(&addrs, None).await
            };
            Box::new(stream.map_err(|error| error.to_string())?)
        };
        if url.scheme() == "https" {
            let client = match tls_client {
                Some(client) => client,
                None => {
                    let roots = if self.kind == RequestKind::CoreUpdate {
                        build_root_store(true, &[]).map_err(|error| error.to_string())?
                    } else {
                        global_trust_roots(certificates)
                    };
                    let client = TlsClient::new_with_trust_roots(roots)
                        .map_err(|error| error.to_string())?;
                    tls_client.insert(client)
                }
            };
            let stream =
                tokio::time::timeout(TLS_HANDSHAKE_TIMEOUT, client.connect(outbound, host))
                    .await
                    .map_err(|_| {
                        let mut display_url = url.clone();
                        if display_url.password().is_some() {
                            let _ = display_url.set_password(Some("***"));
                        }
                        format!(
                            "Get {:?}: net/http: TLS handshake timeout",
                            display_url.as_str()
                        )
                    })?
                    .map_err(|error| error.to_string())?;
            Ok(Box::new(stream))
        } else {
            Ok(outbound)
        }
    }
}

fn header_empty(headers: &HeaderMap, name: HeaderName) -> bool {
    headers.get(name).is_none_or(HeaderValue::is_empty)
}

fn basic_auth(url: &Url) -> Result<Option<HeaderValue>, String> {
    if url.username().is_empty() && url.password().is_none() {
        return Ok(None);
    }
    let mut credentials = Vec::new();
    credentials.extend(percent_decode_str(url.username()));
    credentials.push(b':');
    credentials.extend(percent_decode_str(url.password().unwrap_or_default()));
    HeaderValue::from_str(&format!("Basic {}", STANDARD.encode(credentials)))
        .map(Some)
        .map_err(|error| error.to_string())
}

fn redirect_can_forward_credentials(initial: &Url, next: &Url) -> bool {
    let (Some(initial), Some(next)) = (initial.host_str(), next.host_str()) else {
        return false;
    };
    next == initial
        || (!next.contains([':', '%'])
            && next
                .strip_suffix(initial)
                .is_some_and(|prefix| prefix.ends_with('.')))
}

fn redirect_referer(
    url: &Url,
    next: &Url,
    headers: &HeaderMap,
) -> Result<Option<HeaderValue>, String> {
    if url.scheme() == "https" && next.scheme() == "http" || !header_empty(headers, header::REFERER)
    {
        return Ok(None);
    }
    let mut referer = url.clone();
    let _ = referer.set_password(None);
    let _ = referer.set_username("");
    HeaderValue::from_str(referer.as_str())
        .map(Some)
        .map_err(|error| error.to_string())
}

async fn drain_redirect(mut body: hyper::body::Incoming) -> bool {
    if body.size_hint().lower() > MAX_REDIRECT_BODY as u64 {
        return false;
    }
    let mut remaining = MAX_REDIRECT_BODY;
    while let Some(frame) = body.frame().await {
        let Ok(frame) = frame else { return false };
        if let Some(data) = frame.data_ref() {
            let Some(new_remaining) = remaining.checked_sub(data.len()) else {
                return false;
            };
            remaining = new_remaining;
        }
    }
    true
}

fn ensure_download_limit(bytes: &[u8], limit: Option<u64>) -> Result<(), String> {
    if let Some(limit) = limit
        && bytes.len() as u64 >= limit
    {
        return Err(format!("attempted to read more than {limit} bytes"));
    }
    Ok(())
}

fn provider_url(source: &str) -> Result<Url, String> {
    let url = Url::parse(source).map_err(|error| match error {
        url::ParseError::RelativeUrlWithoutBase => "unsupported protocol scheme \"\"".to_owned(),
        error => format!("invalid provider URL: {error}"),
    })?;
    // The WHATWG parser repairs `http:rules.yaml` into a request to a host.
    // Mihomo requires an actual HTTP authority; never dial a repaired target.
    let authority = source.split_once("://").is_some_and(|(scheme, rest)| {
        scheme.eq_ignore_ascii_case(url.scheme()) && !rest.starts_with(['/', '\\'])
    });
    if !supported(&url) || !authority {
        return Err("provider URL must use http or https with a host".to_owned());
    }
    Ok(url)
}

fn supported(url: &Url) -> bool {
    matches!(url.scheme(), "http" | "https") && url.has_host()
}

// Explicit provider size-limit clips the decoded body for Mihomo compatibility.
// The independent safety ceiling rejects overflow; never publish a valid prefix.
async fn download_body(
    body: Incoming,
    gzip: bool,
    limit: Option<u64>,
    core_update: bool,
    ceiling: u64,
) -> Result<Vec<u8>, String> {
    let wire_limit = if core_update {
        limit
            .and_then(|n| n.checked_sub(1))
            .ok_or("invalid core download limit")?
            .min(ceiling)
    } else {
        ceiling
    };
    let read_limit = limit.unwrap_or(ceiling + 1).min(ceiling + 1);
    if (gzip || core_update || read_limit > ceiling) && body.size_hint().lower() > wire_limit {
        if core_update {
            return Err(format!("attempted to read more than {read_limit} bytes"));
        }
        return Err(format!("download exceeds {wire_limit} bytes"));
    }
    let bytes = if gzip {
        read_gzip_body(body, read_limit, wire_limit).await?
    } else {
        read_body(body, read_limit).await?
    };
    if bytes.len() as u64 > ceiling {
        return Err(format!("resource exceeds {ceiling} bytes"));
    }
    if core_update {
        ensure_download_limit(&bytes, limit)?;
    }
    Ok(bytes)
}

async fn read_body(mut body: Incoming, mut remaining: u64) -> Result<Vec<u8>, String> {
    let mut bytes = Vec::new();
    while remaining > 0 {
        let Some(frame) = body.frame().await else {
            break;
        };
        let frame = frame.map_err(|error| error.to_string())?;
        if let Ok(data) = frame.into_data() {
            let len = (data.len() as u64).min(remaining);
            bytes
                .try_reserve(len as usize)
                .map_err(|error| error.to_string())?;
            bytes.extend_from_slice(&data[..len as usize]);
            remaining -= len;
        }
    }
    Ok(bytes)
}

struct GzipInput {
    frames: mpsc::Receiver<io::Result<Bytes>>,
    current: Bytes,
}

impl Read for GzipInput {
    fn read(&mut self, dest: &mut [u8]) -> io::Result<usize> {
        if dest.is_empty() {
            return Ok(0);
        }
        while self.current.is_empty() {
            let Some(frame) = self.frames.blocking_recv() else {
                return Ok(0);
            };
            self.current = frame?;
        }
        let len = self.current.len().min(dest.len());
        self.current.copy_to_slice(&mut dest[..len]);
        Ok(len)
    }
}

async fn read_gzip_body(
    mut body: Incoming,
    limit: u64,
    mut wire_limit: u64,
) -> Result<Vec<u8>, String> {
    let (sender, frames) = mpsc::channel(4);
    let mut decoded = tokio::task::spawn_blocking(move || {
        let input = GzipInput {
            frames,
            current: Bytes::new(),
        };
        let mut bytes = Vec::new();
        flate2::read::MultiGzDecoder::new(input)
            .take(limit)
            .read_to_end(&mut bytes)?;
        Ok::<_, io::Error>(bytes)
    });
    let feed = async move {
        while let Some(frame) = body.frame().await {
            let item = match frame {
                Ok(frame) => {
                    let Ok(data) = frame.into_data() else {
                        continue;
                    };
                    if let Some(left) = wire_limit.checked_sub(data.len() as u64) {
                        wire_limit = left;
                        Ok(data)
                    } else {
                        Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "compressed download exceeds size limit",
                        ))
                    }
                }
                Err(error) => Err(io::Error::other(error)),
            };
            let failed = item.is_err();
            if sender.send(item).await.is_err() || failed {
                break;
            }
        }
    };
    let result = tokio::select! {
        result = &mut decoded => result,
        () = feed => decoded.await,
    };
    result
        .map_err(|error| error.to_string())?
        .map_err(|error| error.to_string())
}

struct HttpConnection {
    sender: http1::SendRequest<Empty<Bytes>>,
    driver: tokio::task::JoinHandle<Result<(), hyper::Error>>,
}

impl Drop for HttpConnection {
    fn drop(&mut self) {
        self.driver.abort();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    async fn body(data: &[u8], chunked: bool) -> Incoming {
        let (client, mut server) = tokio::io::duplex(4096);
        let (mut tx, driver) = http1::handshake(TokioIo::new(client)).await.unwrap();
        tokio::spawn(driver);
        let send = async {
            let mut request = [0; 1024];
            assert_ne!(server.read(&mut request).await.unwrap(), 0);
            let head = if chunked {
                format!("Transfer-Encoding: chunked\r\n\r\n{:x}\r\n", data.len())
            } else {
                format!("Content-Length: {}\r\n\r\n", data.len())
            };
            server
                .write_all(format!("HTTP/1.1 200 OK\r\n{head}").as_bytes())
                .await
                .unwrap();
            server.write_all(data).await.unwrap();
            if chunked {
                server.write_all(b"\r\n0\r\n\r\n").await.unwrap();
            }
        };
        let (_, response) =
            tokio::join!(send, tx.send_request(Request::new(Empty::<Bytes>::new())));
        response.unwrap().into_body()
    }

    #[tokio::test]
    async fn hard_limits_reject_instead_of_installing_a_prefix() {
        for chunked in [false, true] {
            for gzip in [false, true] {
                for size in [63, 64, 65, 1024] {
                    let payload = vec![b'x'; size];
                    let wire = if gzip {
                        let mut encoder =
                            flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
                        encoder.write_all(&payload).unwrap();
                        encoder.finish().unwrap()
                    } else {
                        payload.clone()
                    };
                    let result =
                        download_body(body(&wire, chunked).await, gzip, None, false, 64).await;
                    if size <= 64 {
                        assert_eq!(result.unwrap(), payload);
                    } else {
                        assert!(result.unwrap_err().contains("exceeds"));
                    }
                }
            }
            let clipped =
                download_body(body(b"abcdef", chunked).await, false, Some(3), false, 4).await;
            assert_eq!(clipped.unwrap(), b"abc");
            let invalid =
                download_body(body(b"bad gzip", chunked).await, true, None, false, 64).await;
            assert!(invalid.is_err());
        }
    }

    #[tokio::test]
    async fn unusable_provider_urls_keep_cached_and_fallback_data_after_refresh() {
        use crate::config::parse_and_validate_at;
        use crate::stats::ConnectionManager;
        use mahoro_rules::geodata::router::DomainMatcher;

        let dir = tempfile::tempdir().unwrap();
        let home = dir.path();
        // Omitted and explicitly empty URLs share Mihomo's default cache key.
        let empty = "d41d8cd98f00b204e9800998ecf8427e";
        std::fs::create_dir(home.join("proxies")).unwrap();
        std::fs::create_dir(home.join("rules")).unwrap();
        std::fs::write(
            home.join("proxies").join(empty),
            "proxies:\n  - {type: direct, name: cached}\n",
        )
        .unwrap();
        std::fs::write(
            home.join("rules").join(empty),
            "payload:\n  - cached.test\n",
        )
        .unwrap();
        std::fs::write(home.join("rules.yaml"), "payload:\n  - other.test\n").unwrap();
        let config = parse_and_validate_at(
            br#"
proxy-providers:
  local: {type: http, url: ''}
  standby: {type: http, url: nodes.yaml, payload: [{type: direct, name: fallback}]}
rule-providers:
  local: {type: http, behavior: domain}
  standby: {type: http, behavior: domain, url: rules.yaml, payload: [fallback.test]}
"#,
            home,
        )
        .unwrap();
        let tunnel =
            Tunnel::from_validated_config_at(&config, None, ConnectionManager::new(), home)
                .unwrap();
        tunnel.initialize_providers().await;
        for (name, node, domain) in [
            ("local", "cached", "cached.test"),
            ("standby", "fallback", "fallback.test"),
        ] {
            let proxies = &tunnel.proxy_providers()[name];
            let rules = &tunnel.rule_providers()[name];
            let proxy_stamp = proxies.snapshot().updated_at;
            let rule_stamp = rules.info().updated_at;
            for error in [
                tunnel.refresh_proxy_provider(proxies).await.unwrap_err(),
                tunnel.refresh_rule_provider(rules).await.unwrap_err(),
            ] {
                assert!(error.contains("unsupported protocol scheme"), "{error}");
            }
            assert_eq!(proxies.snapshot().proxies[0].name(), node);
            assert!(rules.apply_domain(domain));
            assert!(!rules.apply_domain("other.test"));
            assert_eq!(proxies.snapshot().updated_at, proxy_stamp);
            assert_eq!(rules.info().updated_at, rule_stamp);
        }
        tunnel.stop_provider_updates();
    }

    #[test]
    fn provider_urls_require_an_explicit_http_authority() {
        for source in ["http:rules.yaml", "https:/rules.yaml", "http:///rules.yaml"] {
            assert!(provider_url(source).is_err(), "{source}");
        }
        let url = provider_url("HTTPS://localhost:8443/rules.yaml").unwrap();
        assert_eq!(url.as_str(), "https://localhost:8443/rules.yaml");
    }

    #[tokio::test]
    async fn provider_url_errors_do_not_relax_path_header_or_geodata_checks() {
        let dir = tempfile::tempdir().unwrap();
        let home = dir.path();
        let provider = |fields| {
            let fields = serde_json::from_value(fields).unwrap();
            HttpResource::from_config(&StructureDecoder::new_weak(&fields), home, "rules", "test")
        };
        let unsafe_path = provider(serde_json::json!({"url": "", "path": "../escape"}));
        assert!(matches!(unsafe_path, Err(error) if error.contains("SAFE_PATHS")));
        let header = provider(serde_json::json!({"url": "rules.yaml", "header": []}));
        assert!(matches!(header, Err(error) if error.contains("header")));
        let settings = HttpSettings::default();
        for url in ["file:///rules.yaml", "http://"] {
            let resource = provider(serde_json::json!({"url": url})).unwrap();
            assert!(HttpResource::for_geodata(url, resource.file.clone()).is_err());
            let result = resource
                .refresh(None, &settings, None, |_| Ok(()), |_| {})
                .await;
            assert!(matches!(result, Err(error) if error.contains("provider URL")));
        }
    }

    #[test]
    fn large_header_lists_are_configuration_errors() {
        let dir = tempfile::tempdir().unwrap();
        let fields = serde_json::from_value(serde_json::json!({
            "url": "http://localhost/",
            "header": {"X-List": vec!["x"; MAX_PROVIDER_HEADERS + 1]}
        }))
        .unwrap();
        let result = HttpResource::from_config(
            &StructureDecoder::new_weak(&fields),
            dir.path(),
            "rules",
            "test",
        );
        assert!(matches!(result, Err(error) if error.contains("headers")));
    }

    #[tokio::test]
    async fn unchanged_remote_bytes_repair_missing_and_damaged_disk_cache() {
        use tokio::io::{AsyncBufReadExt, BufReader};
        let dir = tempfile::tempdir().unwrap();
        let cache = Arc::new(crate::cache::CacheStore::open(dir.path().join("cache.db")).unwrap());
        let raw = RawConfig {
            etag_support: true,
            ..Default::default()
        };
        let tunnel = Tunnel::from_raw_config(&raw, Some(cache)).unwrap();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let file = ResourceFile::new(dir.path(), "feed".as_ref()).unwrap();
        let url = format!("http://{}/feed", listener.local_addr().unwrap());
        let resource = HttpResource::for_geodata(&url, file.clone()).unwrap();
        let settings = HttpSettings::from(&raw);
        let fetch = |hash| resource.refresh(Some(&tunnel), &settings, hash, |_| Ok(()), |_| {});
        let server = tokio::spawn(async move {
            for conditional in [false, false, false, true] {
                let mut socket = BufReader::new(listener.accept().await.unwrap().0);
                let mut headers = String::new();
                while !headers.ends_with("\r\n\r\n") {
                    assert_ne!(socket.read_line(&mut headers).await.unwrap(), 0);
                }
                assert_eq!(
                    headers.to_lowercase().contains("if-none-match: \"v1\""),
                    conditional
                );
                let response = if conditional {
                    "HTTP/1.1 304 Not Modified\r\n\r\n"
                } else {
                    "HTTP/1.1 200 OK\r\nETag: \"v1\"\r\nContent-Length: 4\r\n\r\ngood"
                };
                socket.write_all(response.as_bytes()).await.unwrap();
            }
        });
        let update = fetch(None).await.unwrap().unwrap();
        update.file.commit().unwrap();
        let stale = std::time::SystemTime::UNIX_EPOCH;
        for contents in [None, Some(b"evil"), Some(b"good")] {
            if let Some(data) = contents {
                let mut cached = std::fs::File::create(file.path()).unwrap();
                cached.write_all(data).unwrap();
                cached.set_modified(stale).unwrap();
            } else {
                std::fs::remove_file(file.path()).unwrap();
            }
            assert!(fetch(Some(update.hash)).await.unwrap().is_none());
            let (bytes, modified) = file.read().unwrap();
            assert_eq!(bytes, b"good");
            assert!(modified.unwrap() > stale);
        }
        server.await.unwrap();
    }
}

#[cfg(all(test, feature = "mitm-script"))]
mod asset_tests {
    use super::*;
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

    #[tokio::test]
    async fn expired_startup_only_uses_matching_source_or_pin() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("asset.js");
        let cache = Arc::new(crate::cache::CacheStore::open(dir.path().join("cache.db")).unwrap());
        let raw = RawConfig {
            etag_support: false,
            ..Default::default()
        };
        let tunnel = Tunnel::from_raw_config(&raw, None).unwrap();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}/asset.js", listener.local_addr().unwrap());
        let other = format!("{url}?source=other");
        let assets = MitmAssetLoader {
            tunnel: &tunnel,
            raw: &raw,
            cache: Some(&cache),
            policy: MitmAssetPolicy::PreferCache {
                deadline: tokio::time::Instant::now(),
            },
        };
        std::fs::write(&path, b"good").unwrap();
        let hash = Sha256::digest(b"good").into();
        cache
            .set_etag_with_hash(
                &url,
                &EtagWithHash {
                    hash,
                    ..Default::default()
                },
            )
            .unwrap();

        assert_eq!(assets.fetch(&url, &path, None, 4).await.unwrap().0, b"good");
        let pin = hex::encode(hash);
        assert_eq!(
            assets.fetch(&other, &path, Some(&pin), 4).await.unwrap().0,
            b"good"
        );
        assert!(
            assets
                .fetch(&other, &path, None, 4)
                .await
                .unwrap_err()
                .contains("timed out")
        );
        assert!(assets.fetch(&url, &path, None, 3).await.is_err());
        std::fs::write(&path, b"edit").unwrap();
        assert!(assets.fetch(&url, &path, None, 4).await.is_err());
        assert!(assets.fetch(&url, &path, Some(&pin), 4).await.is_err());
    }

    #[tokio::test]
    async fn failed_refresh_preserves_validator_and_never_falls_back() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("asset.js");
        let cache = Arc::new(crate::cache::CacheStore::open(dir.path().join("cache.db")).unwrap());
        let raw = RawConfig {
            etag_support: true,
            ..Default::default()
        };
        let tunnel = Tunnel::from_raw_config(&raw, None).unwrap();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}/asset.js", listener.local_addr().unwrap());
        let other = format!("{url}?source=other");
        let assets = MitmAssetLoader {
            tunnel: &tunnel,
            raw: &raw,
            cache: Some(&cache),
            policy: MitmAssetPolicy::Refresh(&url),
        };
        let old = EtagWithHash {
            hash: Sha256::digest(b"good").into(),
            etag: "\"v1\"".to_owned(),
            updated_unix_secs: 42,
        };
        std::fs::write(&path, b"good").unwrap();
        cache.set_etag_with_hash(&url, &old).unwrap();
        let serve = tokio::spawn(async move {
            for _ in 0..2 {
                let (mut socket, _) = listener.accept().await.unwrap();
                let mut lines = BufReader::new(&mut socket).lines();
                while let Some(line) = lines.next_line().await.unwrap() {
                    if line.is_empty() {
                        break;
                    }
                    assert!(!line.to_ascii_lowercase().starts_with("if-none-match:"));
                }
                socket
                    .write_all(b"HTTP/1.1 503 Unavailable\r\nConnection: close\r\n\r\n")
                    .await
                    .unwrap();
            }
        });
        assert!(
            assets
                .fetch(&url, &path, None, 4)
                .await
                .unwrap_err()
                .contains("503")
        );
        assert_eq!(cache.get_etag_with_hash(&url).unwrap(), Some(old));
        assert_eq!(std::fs::read(&path).unwrap(), b"good");
        assert!(
            assets
                .fetch(&other, &path, None, 4)
                .await
                .unwrap_err()
                .contains("503")
        );
        serve.await.unwrap();
    }

    #[tokio::test]
    async fn asset_limit_applies_to_downloads_revalidation_and_offline_fallback() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("asset.js");
        let cache = Arc::new(crate::cache::CacheStore::open(dir.path().join("cache.db")).unwrap());
        let raw = RawConfig {
            etag_support: true,
            ..Default::default()
        };
        let tunnel = Tunnel::from_raw_config(&raw, None).unwrap();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}/asset.js", listener.local_addr().unwrap());
        let assets = MitmAssetLoader {
            tunnel: &tunnel,
            raw: &raw,
            cache: Some(&cache),
            policy: MitmAssetPolicy::Revalidate,
        };
        let get = |limit| assets.fetch(&url, &path, None, limit);
        let serve = tokio::spawn(async move {
            for (status, body, conditional) in [
                ("200 OK", "good", false),
                ("304 Not Modified", "", true),
                ("500 Error", "", false),
                ("200 OK", "large", true),
                ("200 OK", "next", false),
                ("500 Error", "", true),
            ] {
                let (mut socket, _) = listener.accept().await.unwrap();
                let mut input = BufReader::new(&mut socket).lines();
                let mut matched = false;
                while let Some(line) = input.next_line().await.unwrap() {
                    if line.is_empty() {
                        break;
                    }
                    matched |= line.eq_ignore_ascii_case("If-None-Match: \"v1\"");
                }
                assert_eq!(matched, conditional);
                let reply = format!(
                    "HTTP/1.1 {status}\r\nConnection: close\r\nETag: \"v1\"\r\nContent-Length: {}\r\n\r\n{body}",
                    body.len()
                );
                socket.write_all(reply.as_bytes()).await.unwrap();
            }
        });
        assert_eq!(get(4).await.unwrap().0, b"good");
        assert_eq!(get(4).await.unwrap().0, b"good");
        assert!(get(3).await.is_err());
        assert!(get(4).await.unwrap_err().contains("exceeds"));
        assert_eq!(std::fs::read(&path).unwrap(), b"good");
        std::fs::write(&path, b"edit").unwrap();
        assert_eq!(get(4).await.unwrap().0, b"next");
        assert_eq!(get(4).await.unwrap().0, b"next");
        serve.await.unwrap();
    }
}
