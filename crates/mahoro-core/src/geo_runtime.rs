use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU8, Ordering};
use std::sync::{Arc, OnceLock, Weak};

use mahoro_rules::mmdb::{AsnReader, IpReader};
use mahoro_rules::provider::{ClassicalRules, ProviderRules};

use crate::config::RawConfig;
use crate::dns_config::{Geodata, GeodataSettings, required_geodata};
use crate::geo_rules::{AsnRules, GeoIpRules, GeoRuleLists, GeoSiteRules};
use crate::tunnel::Tunnel;

pub(crate) enum GeoContent {
    GeoIp,
    GeoSite,
    Mmdb(Arc<IpReader>),
    Asn(Arc<AsnReader>),
}

#[cfg(feature = "embed")]
pub(crate) const MAX_GEO_BYTES: usize = 64 * 1024 * 1024;

#[cfg(feature = "embed")]
impl GeoContent {
    pub(crate) fn validate(
        kind: Geodata,
        bytes: std::borrow::Cow<'_, [u8]>,
    ) -> Result<Self, String> {
        use mahoro_rules::geodata::loader::{validate_geoip, validate_geosite};

        if bytes.is_empty() || bytes.len() > MAX_GEO_BYTES {
            return Err("invalid geodata size".into());
        }
        match kind {
            Geodata::GeoIp => {
                validate_geoip(&bytes).map_err(|e| e.to_string())?;
                Ok(Self::GeoIp)
            }
            Geodata::GeoSite => {
                validate_geosite(&bytes).map_err(|e| e.to_string())?;
                Ok(Self::GeoSite)
            }
            Geodata::Mmdb => Ok(Self::Mmdb(Arc::new(IpReader::from_candidate(
                bytes.into_owned(),
            )?))),
            Geodata::Asn => Ok(Self::Asn(Arc::new(AsnReader::from_candidate(
                bytes.into_owned(),
            )?))),
        }
    }

    /// 落盘提交后重新以只读文件映射打开 MMDB，避免在线更新路径在堆上保留整库副本。
    #[cfg(unix)]
    pub(crate) fn reopen_file(self, path: &Path) -> Self {
        match self {
            Self::Mmdb(existing) => IpReader::open(path)
                .map(|reader| Self::Mmdb(Arc::new(reader)))
                .unwrap_or(Self::Mmdb(existing)),
            Self::Asn(existing) => AsnReader::open(path)
                .map(|reader| Self::Asn(Arc::new(reader)))
                .unwrap_or(Self::Asn(existing)),
            other => other,
        }
    }
}

/// 已校验且已落盘的候选；丢弃会清理临时文件，并释放同目录同资源的更新锁。
#[cfg(feature = "embed")]
#[must_use]
pub struct GeoCandidate {
    owner: Weak<GeoRuntime>,
    file: crate::resource::StagedFile,
    content: GeoContent,
    _lock: tokio::sync::OwnedMutexGuard<()>,
}

/// The configured databases and matcher caches shared by routing, DNS and rule providers.
pub struct GeoRuntime {
    pub(crate) sites: Arc<GeoSiteRules>,
    pub(crate) ips: Arc<GeoIpRules>,
    pub(crate) asns: AsnRules,
    ip_database: Geodata,
    pub(crate) home: PathBuf,
    pub(crate) settings: GeodataSettings,
    used: AtomicU8,
    tunnel: OnceLock<Weak<Tunnel>>,
}

impl GeoRuntime {
    pub(crate) fn new(
        raw: &RawConfig,
        home: &Path,
        rules: &GeoRuleLists<'_>,
    ) -> Result<Self, String> {
        let settings = GeodataSettings::from(raw);
        let sites = Arc::new(GeoSiteRules::new(raw, home, settings.loader.clone()));
        let ips = Arc::new(GeoIpRules::new(raw, home, settings.loader.clone()));
        let asns = AsnRules::new(home);
        sites.preload(&rules.sites)?;
        ips.preload(&rules.countries)?;
        if rules.asn {
            asns.preload()?;
        }
        let usage = required_geodata(raw, rules).fold(0, |mask, kind| mask | kind.usage_flag());
        Ok(Self {
            sites,
            ips,
            asns,
            ip_database: Geodata::for_ip(raw),
            home: home.to_owned(),
            settings,
            used: AtomicU8::new(usage),
            tunnel: OnceLock::new(),
        })
    }

    pub(crate) fn attach(&self, tunnel: &Arc<Tunnel>) {
        let _ = self.tunnel.set(Arc::downgrade(tunnel));
    }

    pub(crate) fn inherit_usage(&self, previous: &Self) {
        self.used
            .fetch_or(previous.used.load(Ordering::Relaxed), Ordering::Relaxed);
    }

    /// 只查询本地国家和 ASN 库。首次查询可能打开文件，宿主需在阻塞线程调用。
    #[cfg(feature = "embed")]
    pub fn lookup_ip(&self, ip: std::net::IpAddr) -> (Vec<String>, String) {
        let ip = ip.to_canonical();
        (
            self.ips.lookup_code(&self.home, ip),
            self.asns.lookup_asn(ip),
        )
    }

    /// 在后台校验并暂存，尚不改变文件或查询结果。同一资源的下一次准备会等到提交或取消。
    #[cfg(feature = "embed")]
    pub async fn prepare_update(
        self: &Arc<Self>,
        kind: Geodata,
        bytes: Vec<u8>,
    ) -> Result<GeoCandidate, String> {
        if bytes.is_empty() || bytes.len() > MAX_GEO_BYTES {
            return Err("invalid geodata size".into());
        }
        let lock = kind.lock(&self.home).await;
        let runtime = self.clone();
        tokio::task::spawn_blocking(move || {
            // 沿用规则绑定的文件名，避免暂时缺失的大小写别名被替换成另一个文件。
            let path = match (kind, runtime.ips.as_ref()) {
                (Geodata::GeoSite, _) => &runtime.sites.path,
                (Geodata::Asn, _) => &runtime.asns.path,
                (Geodata::GeoIp, GeoIpRules::Dat { path, .. })
                | (Geodata::Mmdb, GeoIpRules::Mmdb { path, .. }) => path,
                _ => &kind.path(&runtime.home),
            };
            let name = path.file_name().ok_or("missing geodata filename")?;
            let target = crate::resource::ResourceFile::geodata(&runtime.home, Path::new(name))?;
            // 文件先写到同目录临时路径；MMDB/ASN 随即释放堆缓冲区并直接基于暂存文件只读映射校验。
            let file = target.stage(&bytes)?;
            let content = match kind {
                Geodata::Mmdb => {
                    drop(bytes);
                    GeoContent::Mmdb(Arc::new(IpReader::open_candidate(file.path())?))
                }
                Geodata::Asn => {
                    drop(bytes);
                    GeoContent::Asn(Arc::new(AsnReader::open_candidate(file.path())?))
                }
                Geodata::GeoIp | Geodata::GeoSite => GeoContent::validate(kind, bytes.into())?,
            };
            Ok(GeoCandidate {
                owner: Arc::downgrade(&runtime),
                file,
                content,
                _lock: lock,
            })
        })
        .await
        .map_err(|e| e.to_string())?
    }

    /// 宿主在提交边界从当前隧道取回运行时，避免热切换后安装上一代的候选。
    #[cfg(feature = "embed")]
    pub fn install(&self, candidate: GeoCandidate) -> Result<(), String> {
        if !std::ptr::eq(self, candidate.owner.as_ptr()) {
            return Err("geodata candidate belongs to another runtime".into());
        }
        candidate.file.commit()?;
        self.publish(candidate.content);
        Ok(())
    }

    pub(crate) async fn update(self: &Arc<Self>, tunnel: &Arc<Tunnel>) -> Result<(), String> {
        let usage = self.used.load(Ordering::Relaxed);
        let mut updates = tokio::task::JoinSet::new();
        for kind in self
            .databases()
            .filter(|kind| usage & kind.usage_flag() != 0)
        {
            let geo = self.clone();
            let tunnel = tunnel.clone();
            updates.spawn(async move {
                let _file = kind.lock(&geo.home).await;
                if let Some(content) = kind.update(&geo.settings, &geo.home, &tunnel).await? {
                    geo.publish(content);
                }
                Ok::<(), String>(())
            });
        }
        let mut first_error = None;
        while let Some(result) = updates.join_next().await {
            if let Err(error) = result
                .map_err(|error| error.to_string())
                .and_then(|result| result)
            {
                first_error.get_or_insert(error);
            }
        }
        first_error.map_or(Ok(()), Err)
    }

    pub(crate) async fn prepare_provider(
        self: &Arc<Self>,
        name: &str,
        rules: ProviderRules,
        use_runtime: bool,
    ) -> Result<ProviderRules, String> {
        let ProviderRules::Classical(rules) = rules else {
            return Ok(rules);
        };
        let required = self.required(&GeoRuleLists::from_rules(rules.rules()));
        if required == 0 {
            return Ok(ProviderRules::Classical(rules));
        }
        self.used.fetch_or(required, Ordering::Relaxed);
        let tunnel = if use_runtime {
            self.tunnel.get().and_then(Weak::upgrade)
        } else {
            None
        };
        let mut unavailable = 0;
        for kind in self
            .databases()
            .filter(|kind| required & kind.usage_flag() != 0)
        {
            let _file = kind.lock(&self.home).await;
            match kind
                .ensure_available(&self.settings, &self.home, tunnel.as_ref())
                .await
            {
                Ok(Some(content)) => self.publish(content),
                Ok(None) => (),
                Err(error) => {
                    eprintln!("load geodata for rule provider {name}: {error}");
                    unavailable |= kind.usage_flag();
                }
            }
        }
        let geo = self.clone();
        let name = name.to_owned();
        tokio::task::spawn_blocking(move || {
            let rules = rules
                .into_rules()
                .into_iter()
                .filter(|rule| {
                    let lists = GeoRuleLists::from_rules(std::iter::once(rule));
                    if geo.required(&lists) & unavailable != 0 {
                        return false;
                    }
                    let result = (|| {
                        geo.sites.preload(&lists.sites)?;
                        geo.ips.preload(&lists.countries)?;
                        if lists.asn {
                            geo.asns.preload()?;
                        }
                        Ok::<(), String>(())
                    })();
                    if let Err(error) = result {
                        eprintln!(
                            "load Geo rule in provider {name} [{}]: {error}",
                            rule.payload()
                        );
                        return false;
                    }
                    true
                })
                .collect();
            ProviderRules::Classical(ClassicalRules::new(rules))
        })
        .await
        .map_err(|error| error.to_string())
    }

    fn required(&self, lists: &GeoRuleLists<'_>) -> u8 {
        let mut usage = 0;
        if !lists.countries.is_empty() {
            usage |= self.ip_database.usage_flag();
        }
        if !lists.sites.is_empty() {
            usage |= Geodata::GeoSite.usage_flag();
        }
        if lists.asn {
            usage |= Geodata::Asn.usage_flag();
        }
        usage
    }

    fn databases(&self) -> impl Iterator<Item = Geodata> {
        [self.ip_database, Geodata::Asn, Geodata::GeoSite].into_iter()
    }

    fn publish(&self, content: GeoContent) {
        match content {
            GeoContent::GeoIp => self.ips.invalidate_dat(),
            GeoContent::GeoSite => self.sites.invalidate(),
            GeoContent::Mmdb(reader) => self.ips.install_mmdb(reader),
            GeoContent::Asn(reader) => self.asns.install(reader),
        }
    }
}
