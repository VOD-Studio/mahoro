use std::collections::{BTreeSet, HashMap};
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, OnceLock, RwLock};

use arc_swap::{ArcSwap, ArcSwapOption};

use mahoro_common::constant::RuleType;
use mahoro_common::metadata::Metadata;
use mahoro_rules::geodata::loader::{
    LoaderKind, SiteMatcherKind, build_geoip_matcher_from_path, build_geosite_matcher_from_path,
};
use mahoro_rules::geodata::router::{DomainMatcher, IpMatcher};
use mahoro_rules::mmdb::{AsnReader, IpReader};
use mahoro_rules::rule::{Rule, RuleRef};

use crate::config::RawConfig;
use crate::dns_config::Geodata;

type MatcherLoad<T> = Arc<OnceLock<Result<Arc<T>, String>>>;
type Matchers<T> = ArcSwap<RwLock<HashMap<String, MatcherLoad<T>>>>;

pub(crate) struct Reader<T> {
    current: ArcSwapOption<T>,
    initialize: Mutex<()>,
}

impl<T> Default for Reader<T> {
    fn default() -> Self {
        Self {
            current: ArcSwapOption::empty(),
            initialize: Mutex::new(()),
        }
    }
}

impl<T> Reader<T> {
    fn install(&self, candidate: Arc<T>) {
        self.current.store(Some(candidate));
    }
}

// 下载校验和两种 DAT 匹配器共享加载策略；命中缓存时不取锁。
pub(crate) struct GeoLoader(RwLock<LoaderKind>);

impl GeoLoader {
    pub(crate) fn new(raw: &RawConfig) -> Self {
        Self(RwLock::new(LoaderKind::parse(&raw.geodata_loader)))
    }

    pub(crate) fn get(&self) -> LoaderKind {
        *self
            .0
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    #[cfg(feature = "embed")]
    pub(crate) fn set(&self, loader: LoaderKind) {
        *self
            .0
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = loader;
    }
}

pub(crate) struct GeoSiteRules {
    pub(crate) path: PathBuf,
    loader: Arc<GeoLoader>,
    kind: SiteMatcherKind,
    matchers: Matchers<dyn DomainMatcher>,
}

impl GeoSiteRules {
    pub(crate) fn new(raw: &RawConfig, home: &Path, loader: Arc<GeoLoader>) -> Self {
        Self {
            path: Geodata::GeoSite.path(home),
            loader,
            kind: SiteMatcherKind::parse(&raw.geosite_matcher),
            matchers: Matchers::default(),
        }
    }

    pub(crate) fn preload(&self, sites: &BTreeSet<&str>) -> Result<(), String> {
        for site in sites {
            self.matcher(site)?;
        }
        Ok(())
    }

    pub(crate) fn matches(&self, site: &str, domain: &str) -> bool {
        self.matcher(site)
            .is_ok_and(|matcher| matcher.apply_domain(domain))
    }

    pub(crate) fn count(&self, site: &str) -> usize {
        self.matcher(site).map_or(0, |matcher| matcher.count())
    }

    pub(crate) fn list(self: &Arc<Self>, name: &str) -> Result<GeoSiteList, String> {
        self.matcher(name)?;
        Ok(GeoSiteList {
            rules: self.clone(),
            name: name.to_owned(),
        })
    }

    pub(crate) fn invalidate(&self) {
        self.matchers.store(Arc::default());
    }

    fn matcher(&self, site: &str) -> Result<Arc<dyn DomainMatcher>, String> {
        get_matcher(&self.matchers, site, || {
            build_geosite_matcher_from_path(&self.path, site, self.loader.get(), self.kind)
                .map_err(|error| format!("load GeoSite data error, {site}: {error}"))
        })
    }
}

pub(crate) struct GeoSiteList {
    rules: Arc<GeoSiteRules>,
    name: String,
}

impl DomainMatcher for GeoSiteList {
    fn apply_domain(&self, domain: &str) -> bool {
        self.rules.matches(&self.name, domain)
    }

    fn count(&self) -> usize {
        self.rules.count(&self.name)
    }
}

pub(crate) enum GeoIpRules {
    Dat {
        path: PathBuf,
        loader: Arc<GeoLoader>,
        matchers: Matchers<dyn IpMatcher>,
        #[cfg(feature = "embed")]
        reader: Reader<IpReader>,
    },
    Mmdb {
        path: PathBuf,
        reader: Reader<IpReader>,
    },
}

impl GeoIpRules {
    pub(crate) fn new(raw: &RawConfig, home: &Path, loader: Arc<GeoLoader>) -> Self {
        if raw.geodata_mode {
            Self::Dat {
                path: Geodata::GeoIp.path(home),
                loader,
                matchers: Matchers::default(),
                #[cfg(feature = "embed")]
                reader: Reader::default(),
            }
        } else {
            Self::Mmdb {
                path: Geodata::Mmdb.path(home),
                reader: Reader::default(),
            }
        }
    }

    pub(crate) fn preload(&self, countries: &BTreeSet<&str>) -> Result<(), String> {
        for country in countries {
            self.prepare(country)?;
        }
        Ok(())
    }

    pub(crate) fn prepare(&self, country: &str) -> Result<(), String> {
        match self {
            Self::Dat {
                path,
                loader,
                matchers,
                ..
            } => {
                dat_matcher(path, loader, matchers, country)?;
            }
            Self::Mmdb { path, reader } => {
                open_reader(path, reader, |path| IpReader::open(path))?;
            }
        }
        Ok(())
    }

    pub(crate) fn matches(&self, country: &str, metadata: &mut Metadata, source: bool) -> bool {
        let (address, slot) = if source {
            (metadata.src_ip, &mut metadata.src_geo_ip)
        } else {
            (metadata.dst_ip, &mut metadata.dst_geo_ip)
        };
        let Some(ip) = address.map(|ip| ip.to_canonical()) else {
            return false;
        };
        match self {
            Self::Dat { .. } => {
                if slot
                    .as_ref()
                    .is_some_and(|codes| codes.iter().any(|code| code == country))
                {
                    return true;
                }
                let matched = self.match_address(country, ip).unwrap_or(false);
                if matched {
                    slot.get_or_insert_with(Vec::new).push(country.to_owned());
                }
                matched
            }
            Self::Mmdb { path, reader } => {
                let Ok(reader) = open_reader(path, reader, |path| IpReader::open(path)) else {
                    return false;
                };
                slot.get_or_insert_with(|| reader.lookup_code(ip))
                    .iter()
                    .any(|code| code == country)
            }
        }
    }

    pub(crate) fn match_address(&self, country: &str, ip: IpAddr) -> Option<bool> {
        match self {
            Self::Dat {
                path,
                loader,
                matchers,
                ..
            } => dat_matcher(path, loader, matchers, country)
                .ok()
                .map(|matcher| matcher.match_ip(ip)),
            Self::Mmdb { path, reader } => open_reader(path, reader, |path| IpReader::open(path))
                .ok()
                .map(|reader| reader.lookup_code(ip).iter().any(|code| code == country)),
        }
    }

    pub(crate) fn invalidate_dat(&self) {
        if let Self::Dat { matchers, .. } = self {
            matchers.store(Arc::default());
        }
    }

    pub(crate) fn install_mmdb(&self, candidate: Arc<IpReader>) {
        match self {
            Self::Mmdb { reader, .. } => reader.install(candidate),
            #[cfg(feature = "embed")]
            Self::Dat { reader, .. } => reader.install(candidate),
            #[cfg(not(feature = "embed"))]
            Self::Dat { .. } => {}
        }
    }

    #[cfg(feature = "embed")]
    pub(crate) fn lookup_code(&self, home: &Path, ip: IpAddr) -> Vec<String> {
        // DAT 匹配器只能按指定标签判断归属。详情反查用本地 MMDB，不遍历规则或触发下载。
        let reader = match self {
            Self::Mmdb { path, reader } => open_reader(path, reader, |path| IpReader::open(path)),
            Self::Dat { reader, .. } => open_reader(home, reader, |home| {
                IpReader::open(Geodata::Mmdb.path(home))
            }),
        };
        reader.map_or_else(|_| Vec::new(), |reader| reader.lookup_code(ip))
    }

    pub(crate) fn count(&self, country: &str) -> usize {
        match self {
            Self::Dat {
                path,
                loader,
                matchers,
                ..
            } if country != "lan" => {
                dat_matcher(path, loader, matchers, country).map_or(0, |matcher| matcher.count())
            }
            _ => 0,
        }
    }
}

pub(crate) struct AsnRules {
    pub(crate) path: PathBuf,
    reader: Reader<AsnReader>,
}

impl AsnRules {
    pub(crate) fn new(home: &Path) -> Self {
        Self {
            path: Geodata::Asn.path(home),
            reader: Reader::default(),
        }
    }

    pub(crate) fn preload(&self) -> Result<(), String> {
        self.reader().map(|_| ())
    }

    pub(crate) fn matches(&self, expected: &str, metadata: &mut Metadata, source: bool) -> bool {
        let (address, slot) = if source {
            (metadata.src_ip, &mut metadata.src_ip_asn)
        } else {
            (metadata.dst_ip, &mut metadata.dst_ip_asn)
        };
        let Some(ip) = address.map(|ip| ip.to_canonical()) else {
            return false;
        };
        let Ok(reader) = self.reader() else {
            return false;
        };
        let (asn, organization) = reader.lookup_asn(ip);
        *slot = format!("{asn} {organization}");
        asn == expected
    }

    #[cfg(feature = "embed")]
    pub(crate) fn lookup_asn(&self, ip: IpAddr) -> String {
        let Ok(reader) = self.reader() else {
            return String::new();
        };
        let (mut asn, organization) = reader.lookup_asn(ip);
        if asn.is_empty() || asn == "0" {
            return String::new();
        }
        if !organization.is_empty() {
            asn.push(' ');
            asn.push_str(&organization);
        }
        asn
    }

    pub(crate) fn install(&self, candidate: Arc<AsnReader>) {
        self.reader.install(candidate);
    }

    fn reader(&self) -> Result<Arc<AsnReader>, String> {
        open_reader(&self.path, &self.reader, |path| AsnReader::open(path))
    }
}

fn dat_matcher(
    path: &Path,
    loader: &GeoLoader,
    matchers: &Matchers<dyn IpMatcher>,
    country: &str,
) -> Result<Arc<dyn IpMatcher>, String> {
    get_matcher(matchers, country, || {
        build_geoip_matcher_from_path(path, country, loader.get())
            .map_err(|error| format!("[GeoIP] {country}: {error}"))
    })
}

fn open_reader<T, E: std::fmt::Display>(
    path: &Path,
    reader: &Reader<T>,
    open: impl FnOnce(&Path) -> Result<T, E>,
) -> Result<Arc<T>, String> {
    if let Some(loaded) = reader.current.load_full() {
        return Ok(loaded);
    }
    let _guard = reader
        .initialize
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    if let Some(loaded) = reader.current.load_full() {
        return Ok(loaded);
    }
    let loaded = Arc::new(open(path).map_err(|error| format!("{}: {error}", path.display()))?);
    // 发布不等文件 I/O。若打开期间已换代，只返回新库，不能把旧文件放回去。
    let previous = reader
        .current
        .compare_and_swap(&None::<Arc<T>>, Some(loaded.clone()));
    Ok(previous.as_ref().cloned().unwrap_or(loaded))
}

fn get_matcher<T: ?Sized>(
    matchers: &Matchers<T>,
    key: &str,
    load: impl FnOnce() -> Result<Box<T>, String>,
) -> Result<Arc<T>, String> {
    // 单次加载只写入开始时的缓存。换代后，慢查询不能把旧匹配器放回新表。
    let matchers = matchers.load();
    let existing = matchers
        .read()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .get(key)
        .cloned();
    let entry = existing.unwrap_or_else(|| {
        matchers
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .entry(key.to_owned())
            .or_default()
            .clone()
    });
    entry.get_or_init(|| load().map(Arc::from)).clone()
}

#[derive(Default)]
pub(crate) struct GeoRuleLists<'a> {
    pub(crate) sites: BTreeSet<&'a str>,
    pub(crate) countries: BTreeSet<&'a str>,
    pub(crate) asn: bool,
}

impl<'a> GeoRuleLists<'a> {
    pub(crate) fn is_empty(&self) -> bool {
        self.sites.is_empty() && self.countries.is_empty() && !self.asn
    }

    pub(crate) fn from_rules(rules: impl IntoIterator<Item = &'a RuleRef>) -> Self {
        let mut lists = Self::default();
        for rule in rules {
            lists.collect(rule.as_ref());
        }
        lists
    }

    fn collect(&mut self, rule: &'a dyn Rule) {
        match rule.rule_type() {
            RuleType::GeoSite => {
                self.sites.insert(rule.payload());
            }
            RuleType::GeoIp | RuleType::SrcGeoIp if rule.payload() != "lan" => {
                self.countries.insert(rule.payload());
            }
            RuleType::IpAsn | RuleType::SrcIpAsn => self.asn = true,
            _ => {}
        }
        for child in rule.children() {
            self.collect(child.as_ref());
        }
    }
}

#[cfg(test)]
mod matcher_tests {
    use super::*;
    use std::sync::mpsc;
    use std::time::Duration;

    #[test]
    fn database_reader_opens_once_until_invalidation() {
        let reader = Reader::<u8>::default();
        let path = Path::new("Country.mmdb");
        let old = std::thread::scope(|scope| {
            let mut readers = Vec::new();
            for _ in 0..4 {
                readers.push(scope.spawn(|| open_reader(path, &reader, |_| Ok::<_, String>(1))));
            }
            let original = readers.pop().unwrap().join().unwrap().unwrap();
            for loading in readers {
                assert!(Arc::ptr_eq(&original, &loading.join().unwrap().unwrap()));
            }
            original
        });

        reader.install(Arc::new(2));
        let updated = open_reader(path, &reader, |_| Err("should not reopen")).unwrap();
        assert_eq!((*old, *updated), (1, 2));
    }

    #[test]
    fn publishing_a_candidate_wins_against_a_slow_initial_open() {
        let reader = Reader::<u8>::default();
        let (started, starting) = mpsc::channel();
        let (release, blocked) = mpsc::channel();
        std::thread::scope(|scope| {
            let opening = scope.spawn(|| {
                open_reader(Path::new("ASN.mmdb"), &reader, move |_| {
                    started.send(()).unwrap();
                    blocked.recv_timeout(Duration::from_secs(3)).unwrap();
                    Ok::<_, String>(1)
                })
            });
            starting.recv().unwrap();
            reader.install(Arc::new(2));
            release.send(()).unwrap();
            assert_eq!(*opening.join().unwrap().unwrap(), 2);
            assert_eq!(reader.current.load_full().as_deref(), Some(&2));
        });
    }

    #[test]
    fn matcher_loads_share_a_key_and_allow_other_keys_to_finish() {
        let matchers = Matchers::<u8>::default();
        let (started, starting) = mpsc::channel();
        let (release, blocked) = mpsc::channel();
        let (other, receive) = mpsc::channel();
        std::thread::scope(|scope| {
            let active = scope.spawn(|| {
                get_matcher(&matchers, "first", move || {
                    started.send(()).unwrap();
                    blocked.recv_timeout(Duration::from_secs(3)).unwrap();
                    Ok(Box::new(1))
                })
            });
            starting.recv().unwrap();
            let follower =
                scope.spawn(|| get_matcher(&matchers, "first", || panic!("duplicate load")));
            scope.spawn(|| {
                other
                    .send(get_matcher(&matchers, "other", || Ok(Box::new(2))))
                    .unwrap()
            });
            let separate = receive.recv_timeout(Duration::from_secs(2));
            release.send(()).unwrap();
            assert_eq!(*separate.unwrap().unwrap(), 2);
            assert!(Arc::ptr_eq(
                &active.join().unwrap().unwrap(),
                &follower.join().unwrap().unwrap()
            ));
        });
    }

    #[test]
    fn invalidation_does_not_wait_for_or_reuse_a_pending_matcher() {
        let matchers = Matchers::<u8>::default();
        let (started, starting) = mpsc::channel();
        let (release, blocked) = mpsc::channel();
        std::thread::scope(|scope| {
            let old = scope.spawn(|| {
                get_matcher(&matchers, "cn", move || {
                    started.send(()).unwrap();
                    blocked.recv_timeout(Duration::from_secs(3)).unwrap();
                    Ok(Box::new(1))
                })
            });
            starting.recv().unwrap();
            matchers.store(Arc::default());
            let new = get_matcher(&matchers, "cn", || Ok(Box::new(2))).unwrap();
            release.send(()).unwrap();
            assert_eq!(*old.join().unwrap().unwrap(), 1);
            assert_eq!(*new, 2);
            assert!(Arc::ptr_eq(
                &new,
                &get_matcher(&matchers, "cn", || panic!()).unwrap()
            ));
        });
    }

    #[test]
    fn matcher_errors_are_shared_until_the_database_is_invalidated() {
        let matchers = Matchers::<u8>::default();
        let bad = get_matcher(&matchers, "country", || Err("unavailable".to_owned()));
        assert_eq!(bad.unwrap_err(), "unavailable");
        assert_eq!(
            get_matcher(&matchers, "country", || panic!("duplicate load")).unwrap_err(),
            "unavailable"
        );
        matchers.store(Arc::default());
        assert_eq!(
            *get_matcher(&matchers, "country", || Ok(Box::new(7))).unwrap(),
            7
        );
    }
}
