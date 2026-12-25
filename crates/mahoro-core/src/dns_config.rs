//! Compiles DNS response rules, upstream policies and fallback filters.

pub(crate) mod response;

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, LazyLock, Mutex, Weak};

use indexmap::IndexMap;
use mahoro_common::constant::RuleType;
use mahoro_common::metadata::Metadata;
use mahoro_dns::fakeip::{FakeIpFilter, FakeIpFilterMode, FakeIpRule};
use mahoro_dns::fallback::{DnsFallback, GeoIpFilter};
use mahoro_dns::policy::DnsPolicy;
use mahoro_dns::resolver::{NameServer, NameServerProtocol};
use mahoro_rules::geodata::loader::{
    LoaderKind, SiteMatcherKind, load_ip_from_path, load_site_from_path,
};
#[cfg(not(feature = "embed"))]
use mahoro_rules::geodata::loader::{
    build_geoip_matcher_from_bytes, build_geosite_matcher_from_bytes,
};
use mahoro_rules::geodata::router::DomainMatcher;
use mahoro_rules::mmdb;
#[cfg(not(feature = "embed"))]
use mahoro_rules::mmdb::{AsnReader, IpReader};
use mahoro_rules::mrs::RuleBehavior;
use mahoro_rules::rule::RuleMatchHelper;
use mahoro_rules::rule::parser::{parse_rule_payload, parse_rule_with_subrules};
use mahoro_tls::{ca::build_root_store, client::TlsClientOptions};
use tokio::sync::{Mutex as AsyncMutex, OwnedMutexGuard};

use crate::config::string_list::{INVALID_VALUE, format_items};
use crate::config::{RawConfig, RawDns, RawGeoXUrl, StringOrVec};
use crate::geo_rules::{GeoIpRules, GeoRuleLists, GeoSiteRules};
use crate::geo_runtime::GeoContent;
use crate::resource::ResourceFile;
use crate::resource::http::{HttpResource, HttpSettings};
use crate::rule_provider::{RuleProvider, RuleProviders};
use crate::tunnel::Tunnel;

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub enum Geodata {
    GeoIp,
    GeoSite,
    Mmdb,
    Asn,
}

type DatabaseLocks = Mutex<HashMap<(PathBuf, Geodata), Weak<AsyncMutex<()>>>>;
static DATABASE_LOCKS: LazyLock<DatabaseLocks> = LazyLock::new(Default::default);

pub(crate) struct GeodataSettings {
    urls: RawGeoXUrl,
    pub(crate) loader: Arc<crate::geo_rules::GeoLoader>,
    matcher: SiteMatcherKind,
    pub(crate) http: Arc<arc_swap::ArcSwap<HttpSettings>>,
}

impl From<&RawConfig> for GeodataSettings {
    fn from(raw: &RawConfig) -> Self {
        Self {
            urls: raw.geox_url.clone(),
            loader: Arc::new(crate::geo_rules::GeoLoader::new(raw)),
            matcher: SiteMatcherKind::parse(&raw.geosite_matcher),
            http: Arc::new(arc_swap::ArcSwap::from_pointee(HttpSettings::from(raw))),
        }
    }
}

impl Geodata {
    pub(crate) fn usage_flag(self) -> u8 {
        match self {
            Self::GeoIp | Self::Mmdb => 1 << 0,
            Self::GeoSite => 1 << 1,
            Self::Asn => 1 << 2,
        }
    }

    pub(crate) fn for_ip(raw: &RawConfig) -> Self {
        if raw.geodata_mode {
            Self::GeoIp
        } else {
            Self::Mmdb
        }
    }

    pub(crate) fn path(self, home: &Path) -> PathBuf {
        let names: &[&str] = match self {
            Self::GeoIp => &["GeoIP.dat"],
            Self::GeoSite => &["GeoSite.dat"],
            Self::Mmdb => &["geoip.metadb", "Country.mmdb", "geoip.db"],
            Self::Asn => &["ASN.mmdb"],
        };
        data_path(home, names)
    }

    /// Serializes writes even while two configurations share the same data directory.
    pub(crate) async fn lock(self, home: &Path) -> OwnedMutexGuard<()> {
        let directory = home.canonicalize().unwrap_or_else(|_| home.to_owned());
        let key = (directory, self);
        let lock = {
            let mut locks = DATABASE_LOCKS
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            locks.retain(|_, lock| lock.strong_count() != 0);
            if let Some(lock) = locks.get(&key).and_then(Weak::upgrade) {
                lock
            } else {
                let lock = Arc::new(AsyncMutex::new(()));
                locks.insert(key, Arc::downgrade(&lock));
                lock
            }
        };
        lock.lock_owned().await
    }

    fn url(self, urls: &RawGeoXUrl) -> &str {
        match self {
            Self::GeoIp => &urls.geoip,
            Self::GeoSite => &urls.geosite,
            Self::Mmdb => &urls.mmdb,
            Self::Asn => &urls.asn,
        }
    }

    fn available(self, path: &Path, loader: LoaderKind) -> bool {
        let available = match self {
            Self::GeoIp => load_ip_from_path(path, "cn", loader).is_ok(),
            Self::GeoSite => load_site_from_path(path, "cn", loader).is_ok(),
            Self::Mmdb | Self::Asn => return mmdb::verify(path),
        };
        // 有效的自定义 DAT 可能不含 CN；重启后不能因此覆盖宿主安装的数据库。
        #[cfg(feature = "embed")]
        if !available
            && path
                .metadata()
                .is_ok_and(|m| m.len() <= crate::geo_runtime::MAX_GEO_BYTES as u64)
        {
            return std::fs::read(path)
                .is_ok_and(|bytes| GeoContent::validate(self, bytes.into()).is_ok());
        }
        available
    }

    #[cfg(feature = "embed")]
    fn validate(
        self,
        bytes: &[u8],
        _: LoaderKind,
        _: SiteMatcherKind,
    ) -> Result<GeoContent, String> {
        GeoContent::validate(self, bytes.into())
    }

    #[cfg(not(feature = "embed"))]
    fn validate(
        self,
        bytes: &[u8],
        loader: LoaderKind,
        matcher: SiteMatcherKind,
    ) -> Result<GeoContent, String> {
        match self {
            Self::GeoIp => build_geoip_matcher_from_bytes(bytes, "cn", loader)
                .map(|_| GeoContent::GeoIp)
                .map_err(|error| error.to_string()),
            Self::GeoSite => build_geosite_matcher_from_bytes(bytes, "cn", loader, matcher)
                .map(|_| GeoContent::GeoSite)
                .map_err(|error| error.to_string()),
            Self::Mmdb => IpReader::from_bytes(bytes.to_vec())
                .map(|reader| GeoContent::Mmdb(Arc::new(reader)))
                .map_err(|error| error.to_string()),
            Self::Asn => AsnReader::from_bytes(bytes.to_vec())
                .map(|reader| GeoContent::Asn(Arc::new(reader)))
                .map_err(|error| error.to_string()),
        }
    }

    pub(crate) async fn update(
        self,
        settings: &GeodataSettings,
        home: &Path,
        tunnel: &Arc<Tunnel>,
    ) -> Result<Option<GeoContent>, String> {
        let label = match self {
            Self::GeoIp => "GeoIP",
            Self::GeoSite => "GeoSite",
            Self::Mmdb => "MMDB",
            Self::Asn => "ASN",
        };
        let path = self.path(home);
        let name = path
            .file_name()
            .ok_or_else(|| format!("can't save {label} database file: missing file name"))?;
        let file = ResourceFile::geodata(home, Path::new(name))
            .map_err(|error| format!("can't save {label} database file: {error}"))?;
        let resource = HttpResource::for_geo_update(self.url(&settings.urls), file)
            .map_err(|error| format!("can't download {label} database file: {error}"))?;
        let content = resource
            .update_geodata(tunnel, &settings.http.load_full(), label, move |bytes| {
                self.validate(bytes, LoaderKind::Standard, SiteMatcherKind::Succinct)
            })
            .await?;
        #[cfg(all(unix, feature = "embed"))]
        let content = match content {
            Some(content @ (GeoContent::Mmdb(_) | GeoContent::Asn(_))) => {
                let reopened = tokio::task::spawn_blocking(move || content.reopen_file(&path))
                    .await
                    .map_err(|error| error.to_string())?;
                Some(reopened)
            }
            other => other,
        };
        Ok(content)
    }

    /// 需要下载时交回已验证的内容，避免提交后再次打开数据库。
    pub(crate) async fn ensure_available(
        self,
        settings: &GeodataSettings,
        home: &Path,
        tunnel: Option<&Arc<Tunnel>>,
    ) -> Result<Option<GeoContent>, String> {
        let path = self.path(home);
        let existing = path.clone();
        let loader = settings.loader.get();
        let available = tokio::task::spawn_blocking(move || self.available(&existing, loader))
            .await
            .map_err(|error| error.to_string())?;
        if available {
            return Ok(None);
        }
        let filename = path.file_name().ok_or("missing geodata filename")?;
        let file = ResourceFile::geodata(home, Path::new(filename))?;
        let url = self.url(&settings.urls);
        let resource = if tunnel.is_some() {
            HttpResource::for_geo_update(url, file)?
        } else {
            HttpResource::for_geodata(url, file)?
        };
        let matcher = settings.matcher;
        let Some(update) = resource
            .refresh(
                tunnel,
                &settings.http.load_full(),
                None,
                move |bytes| self.validate(bytes, loader, matcher),
                |_| {},
            )
            .await
            .map_err(|error| format!("can't download {}: {error}", path.display()))?
        else {
            return Ok(None);
        };
        update.file.commit()?;
        #[cfg(all(unix, feature = "embed"))]
        if matches!(update.content, GeoContent::Mmdb(_) | GeoContent::Asn(_)) {
            let content = update.content;
            let reopened = tokio::task::spawn_blocking(move || content.reopen_file(&path))
                .await
                .map_err(|error| error.to_string())?;
            return Ok(Some(reopened));
        }
        Ok(Some(update.content))
    }
}

enum PolicySelector {
    Domain,
    GeoSite,
    RuleSet,
}

fn policy_selector(key: &str) -> (PolicySelector, &str) {
    match key.split_once(':') {
        Some((prefix, list)) if prefix.eq_ignore_ascii_case("geosite") => {
            (PolicySelector::GeoSite, list)
        }
        Some((prefix, list)) if prefix.eq_ignore_ascii_case("rule-set") => {
            (PolicySelector::RuleSet, list)
        }
        _ => (PolicySelector::Domain, key),
    }
}

#[cfg(feature = "embed")]
pub(crate) fn dns_rule_providers(dns: &RawDns) -> std::collections::HashSet<String> {
    let mut names = std::collections::HashSet::new();
    if !dns.enable {
        return names;
    }
    names.extend(
        dns.response_rules
            .iter()
            .filter_map(|rule| rule.provider().map(str::to_owned)),
    );
    let filter = dns.uses_fake_ip();
    for key in dns
        .nameserver_policy
        .keys()
        .chain(dns.proxy_server_nameserver_policy.keys())
        .chain(
            dns.fake_ip_filter
                .iter()
                .filter(|_| filter && !dns.fake_ip_uses_rules()),
        )
    {
        if let (PolicySelector::RuleSet, list) = policy_selector(key) {
            let list = list.split_once(':').map_or(list, |(list, _)| list);
            names.extend(list.split(',').map(str::to_owned));
        }
    }
    if filter && dns.fake_ip_uses_rules() {
        for line in &dns.fake_ip_filter {
            let (kind, payload, _, _) = parse_rule_payload(line, true);
            if kind == "RULE-SET" {
                names.insert(payload);
            }
        }
    }
    names
}

pub(crate) fn required_geodata(
    raw: &RawConfig,
    routing: &GeoRuleLists<'_>,
) -> impl Iterator<Item = Geodata> {
    let filters = &raw.dns.fallback_filter;
    let has_fallback = !raw.dns.fallback.is_empty();
    let has_geosite_policy = raw
        .dns
        .nameserver_policy
        .keys()
        .chain(raw.dns.proxy_server_nameserver_policy.keys())
        .any(|key| matches!(policy_selector(key).0, PolicySelector::GeoSite));
    let has_fakeip_geosite = raw.dns.uses_fake_ip()
        && raw.dns.fake_ip_filter.iter().any(|line| {
            if !raw.dns.fake_ip_uses_rules() {
                return matches!(policy_selector(line).0, PolicySelector::GeoSite);
            }
            let (kind, payload, action, _) = parse_rule_payload(line, true);
            kind == "GEOSITE"
                && !payload.is_empty()
                && (action.eq_ignore_ascii_case("real-ip")
                    || action.eq_ignore_ascii_case("fake-ip"))
        });
    let sniffer = &raw.sniffer;
    let has_sniffer_geosite = sniffer
        .force_domain
        .iter()
        .chain(&sniffer.skip_domain)
        .any(|pattern| crate::sniffer::selector(pattern, "geosite").is_some());
    let has_sniffer_geoip = sniffer
        .skip_src_address
        .iter()
        .chain(&sniffer.skip_dst_address)
        .filter_map(|pattern| crate::sniffer::selector(pattern, "geoip"))
        .flatten()
        .any(|country| !country.eq_ignore_ascii_case("lan"));
    [
        (!routing.countries.is_empty()
            || has_sniffer_geoip
            || (has_fallback && filters.geoip && !filters.geoip_code.eq_ignore_ascii_case("lan")))
        .then_some(Geodata::for_ip(raw)),
        (!routing.sites.is_empty()
            || has_geosite_policy
            || raw
                .dns
                .response_rules
                .iter()
                .any(|rule| rule.uses_geosite())
            || has_fakeip_geosite
            || has_sniffer_geosite
            || (has_fallback && !filters.geosite.is_empty()))
        .then_some(Geodata::GeoSite),
        routing.asn.then_some(Geodata::Asn),
    ]
    .into_iter()
    .flatten()
}

pub(crate) fn needs_geodata(raw: &RawConfig, routing: &GeoRuleLists<'_>) -> bool {
    required_geodata(raw, routing).next().is_some()
}

pub(crate) async fn prepare_geodata(
    raw: &RawConfig,
    home: &Path,
    routing: &GeoRuleLists<'_>,
) -> Result<(), String> {
    // A configured fallback can trigger an MMDB download. Validate the
    // addresses first so a malformed URL never starts that download or has
    // its diagnostic masked by an unrelated network error.
    if !raw.dns.fallback.is_empty() {
        primary_nameservers(&raw.dns)?;
        parse_nameservers(
            raw.dns.fallback.iter().map(String::as_str),
            raw.dns.respect_rules,
        )?;
    }
    let settings = GeodataSettings::from(raw);
    for kind in required_geodata(raw, routing) {
        let _file = kind.lock(home).await;
        kind.ensure_available(&settings, home, None).await?;
    }
    Ok(())
}

pub(crate) fn nameserver_policy(
    sites: &Arc<GeoSiteRules>,
    providers: &RuleProviders,
    entries: &IndexMap<String, StringOrVec>,
    field: &str,
    respect_rules: bool,
) -> Result<DnsPolicy, String> {
    // Parse every resolver before checking domains and loading matchers.
    // Errors in a later address take precedence over earlier selector errors.
    let mut parsed = Vec::with_capacity(entries.len());
    for (key, servers) in entries {
        let servers = match servers {
            StringOrVec::Single(server) => parse_nameservers([server.as_str()], respect_rules)?,
            StringOrVec::List(servers) => {
                let formatted = format_items(servers);
                parse_nameservers(formatted.iter().map(AsRef::as_ref), respect_rules)?
            }
            StringOrVec::Invalid => return Err(INVALID_VALUE.to_owned()),
        };
        parsed.push((key, Arc::<[NameServer]>::from(servers)));
    }
    let mut policy = DnsPolicy::default();
    let mut index = 0;
    for (key, servers) in parsed {
        let (selector, list) = policy_selector(key);
        let list = if !matches!(selector, PolicySelector::Domain) && key.contains(',') {
            list.split_once(':').map_or(list, |(list, _)| list)
        } else {
            list
        };
        for entry in list.split(',') {
            match selector {
                PolicySelector::Domain => policy
                    .add_domain(entry, servers.clone())
                    .map_err(|error| format!("{field}[{index}]: {error}"))?,
                PolicySelector::GeoSite => {
                    policy.add_matcher(Arc::new(sites.list(entry)?), servers.clone());
                }
                PolicySelector::RuleSet => {
                    policy.add_matcher(domain_rule_provider(providers, entry)?, servers.clone());
                }
            }
            index += 1;
        }
    }
    Ok(policy)
}

pub(crate) fn parse_nameservers<'a>(
    servers: impl IntoIterator<Item = &'a str>,
    respect_rules: bool,
) -> Result<Vec<NameServer>, String> {
    available_nameservers(NameServer::parse_list(servers, respect_rules)?)
}

pub(crate) fn parse_nameservers_with_addresses<'a>(
    servers: impl IntoIterator<Item = &'a str>,
    respect_rules: bool,
) -> Result<(Vec<NameServer>, Vec<String>), String> {
    let (servers, addresses) = NameServer::parse_list_with_addresses(servers, respect_rules)?;
    Ok((available_nameservers(servers)?, addresses))
}

fn available_nameservers(servers: Vec<NameServer>) -> Result<Vec<NameServer>, String> {
    if !mahoro_outbound::TAILSCALE_ENABLED
        && servers
            .iter()
            .any(|server| server.protocol == NameServerProtocol::Tailscale)
    {
        return Err("Tailscale nameserver is unavailable".to_owned());
    }
    Ok(servers)
}

pub(crate) fn primary_nameservers(dns: &RawDns) -> Result<Vec<NameServer>, String> {
    if dns.enable && dns.nameserver.is_empty() {
        return Err("if DNS configuration is turned on, NameServer cannot be empty".into());
    }
    if dns.respect_rules && dns.proxy_server_nameserver.is_empty() {
        return Err(
            "if “respect-rules” is turned on, “proxy-server-nameserver” cannot be empty".into(),
        );
    }
    response::validate_fakeip(dns)?;
    parse_nameservers(dns.nameserver.iter().map(String::as_str), dns.respect_rules)
}

pub(crate) fn bootstrap_nameservers(dns: &RawDns) -> Result<Vec<NameServer>, String> {
    if dns.default_nameserver.is_empty() {
        return Err("default nameserver should have at least one nameserver".into());
    }
    let bootstrap =
        NameServer::parse_list(dns.default_nameserver.iter().map(String::as_str), false)?;
    if !bootstrap.iter().all(NameServer::valid_for_bootstrap) {
        return Err("default nameserver should be pure IP".into());
    }
    available_nameservers(bootstrap)
}

pub(crate) fn tls_options(raw: &RawConfig) -> TlsClientOptions {
    let mut options = TlsClientOptions::default();
    for certificate in &raw.tls.custom_certificates {
        match build_root_store(false, std::slice::from_ref(certificate)) {
            Ok(_) => options.custom_ca_pems.push(certificate.clone()),
            Err(error) => eprintln!("DNS custom certificate: {error}"),
        }
    }
    options
}

fn domain_rule_provider(
    providers: &RuleProviders,
    name: &str,
) -> Result<Arc<RuleProvider>, String> {
    let provider = providers
        .get(name)
        .ok_or_else(|| format!("not found rule-set: {name}"))?;
    if provider.behavior() == RuleBehavior::IpCidr {
        return Err("rule provider type error, expect domain,actual IPCIDR".into());
    }
    Ok(provider.clone())
}

pub(crate) fn fakeip_filter(
    raw: &RawConfig,
    fallback_addresses: &[String],
    sites: &Arc<GeoSiteRules>,
    providers: &RuleProviders,
    warn: &mut dyn FnMut(String),
) -> Result<FakeIpFilter, String> {
    if !raw.dns.uses_fake_ip() {
        return Ok(FakeIpFilter::default());
    }
    if !raw.dns.fake_ip_uses_rules() {
        return fakeip_list(raw, fallback_addresses, sites, providers, warn);
    }

    let rules = raw
        .dns
        .fake_ip_filter
        .iter()
        .enumerate()
        .map(|(index, line)| {
            fakeip_rule(sites, providers, line)
                .map_err(|error| format!("dns.fake-ip-filter[{index}] [{line}] error: {error}"))
        })
        .collect::<Result<Vec<_>, _>>()?;
    Ok(FakeIpFilter::from_rules(rules))
}

fn fakeip_list(
    raw: &RawConfig,
    fallback_addresses: &[String],
    sites: &Arc<GeoSiteRules>,
    providers: &RuleProviders,
    warn: &mut dyn FnMut(String),
) -> Result<FakeIpFilter, String> {
    let mode = if raw
        .dns
        .fake_ip_filter_mode
        .eq_ignore_ascii_case("whitelist")
    {
        FakeIpFilterMode::Whitelist
    } else {
        FakeIpFilterMode::Blacklist
    };
    let mut filter = FakeIpFilter::new(mode);
    for address in fallback_addresses {
        if address.parse::<std::net::IpAddr>().is_ok() {
            continue;
        }
        if let Err(error) = filter.insert(address) {
            warn(format!(
                "skip fallback nameserver in fake-ip filter: {error}"
            ));
        }
    }
    for (index, pattern) in raw.dns.fake_ip_filter.iter().enumerate() {
        let (selector, list) = policy_selector(pattern);
        if matches!(selector, PolicySelector::Domain) {
            filter
                .insert(pattern)
                .map_err(|error| format!("dns.fake-ip-filter[{index}]: {error}"))?;
            continue;
        }
        let list = list.split_once(':').map_or(list, |(list, _)| list);
        for entry in list.split(',') {
            let matcher = if matches!(selector, PolicySelector::GeoSite) {
                sites
                    .list(entry)
                    .map(|list| Arc::new(list) as Arc<dyn DomainMatcher>)
            } else {
                domain_rule_provider(providers, entry)
                    .map(|provider| provider as Arc<dyn DomainMatcher>)
            };
            filter
                .add_matcher(matcher.map_err(|error| {
                    format!("dns.fake-ip-filter[{index}] {pattern:?}: {error}")
                })?);
        }
    }
    Ok(filter)
}

fn fakeip_rule(
    sites: &Arc<GeoSiteRules>,
    providers: &RuleProviders,
    line: &str,
) -> Result<FakeIpRule, String> {
    let (kind, payload, action, params) = parse_rule_payload(line, true);
    let action = action.to_ascii_lowercase();
    let use_real_ip = match action.as_str() {
        "real-ip" => true,
        "fake-ip" => false,
        _ => {
            return Err(format!(
                "invalid action '{action}', must be 'fake-ip' or 'real-ip'"
            ));
        }
    };

    let provider = if kind == "RULE-SET" {
        let provider = providers
            .get(&payload)
            .ok_or_else(|| format!("rule-set '{payload}' not found"))?;
        if provider.behavior() == RuleBehavior::IpCidr {
            return Err("rule-set behavior is IPCIDR, must be domain or classical".into());
        }
        Some(provider.clone())
    } else {
        None
    };
    let rule = parse_rule_with_subrules(&kind, &payload, &action, &params, None)
        .map_err(|error| error.to_string())?;
    if let Some(provider) = provider {
        let sites = sites.clone();
        return Ok(FakeIpRule::new(use_real_ip, move |metadata| {
            let lookup = |_: &str, metadata: &mut Metadata, helper: &mut RuleMatchHelper<'_>| {
                provider.matches(metadata, helper)
            };
            let mut helper = RuleMatchHelper {
                match_rule_set: Some(&lookup),
                match_geosite: Some(&|site, host| sites.matches(site, host)),
                ..RuleMatchHelper::default()
            };
            rule.matches(metadata, &mut helper).0
        }));
    }

    match rule.rule_type() {
        RuleType::GeoSite => {
            let matcher = sites.list(&payload)?;
            Ok(FakeIpRule::new(use_real_ip, move |metadata| {
                matcher.apply_domain(&metadata.host)
            }))
        }
        RuleType::Domain
        | RuleType::DomainSuffix
        | RuleType::DomainKeyword
        | RuleType::DomainRegex
        | RuleType::DomainWildcard
        | RuleType::Match => Ok(FakeIpRule::new(use_real_ip, move |metadata| {
            rule.matches(metadata, &mut RuleMatchHelper::default()).0
        })),
        _ => Err(format!(
            "rule type '{kind}' not supported, only domain-based rules allowed"
        )),
    }
}

pub(crate) fn fallback(
    nameservers: Vec<NameServer>,
    raw: &RawConfig,
    sites: &Arc<GeoSiteRules>,
    ips: &Arc<GeoIpRules>,
) -> Result<DnsFallback, String> {
    if raw.dns.fallback.is_empty() {
        return Ok(DnsFallback::default());
    }
    let mut fallback = DnsFallback {
        nameservers,
        lazy: raw.dns.fallback_lazy_query,
        ..Default::default()
    };
    let filters = &raw.dns.fallback_filter;
    if filters.geoip {
        fallback.geoip = Some(
            load_geoip(&filters.geoip_code, ips)
                .map_err(|error| format!("load GeoIP dns fallback filter error, {error}"))?,
        );
    }
    for (index, prefix) in filters.ipcidr.iter().enumerate() {
        fallback.cidrs.add_ip_cidr_str(prefix).map_err(|_| {
            let error = mahoro_common::ip_literal::invalid_prefix(prefix);
            format!("DNS FallbackIP[{index}] format error: {error}")
        })?;
    }
    fallback.cidrs.merge();
    for (index, domain) in filters.domain.iter().enumerate() {
        fallback
            .domains
            .insert(domain, ())
            .map_err(|error| format!("DNS FallbackDomain[{index}] format error: {error}"))?;
    }
    if !filters.geosite.is_empty() {
        for (index, site) in filters.geosite.iter().enumerate() {
            fallback
                .geosites
                .push(Box::new(sites.list(site).map_err(|error| {
                    format!("DNS FallbackGeosite[{index}] format error: {error}")
                })?));
        }
    }
    Ok(fallback)
}

fn load_geoip(country: &str, ips: &Arc<GeoIpRules>) -> Result<GeoIpFilter, String> {
    let country = country.to_ascii_lowercase();
    if country == "lan" {
        return Ok(GeoIpFilter::Lan);
    }
    ips.prepare(&country)?;
    let ips = ips.clone();
    Ok(GeoIpFilter::Country(Box::new(move |address| {
        ips.match_address(&country, address)
    })))
}

fn data_path(home: &Path, names: &[&str]) -> PathBuf {
    std::fs::read_dir(home)
        .ok()
        .into_iter()
        .flatten()
        .filter_map(Result::ok)
        .filter(|entry| {
            entry.file_type().is_ok_and(|kind| !kind.is_dir())
                && names
                    .iter()
                    .any(|name| entry.file_name().eq_ignore_ascii_case(name))
        })
        .map(|entry| entry.path())
        .min()
        .unwrap_or_else(|| home.join(names[0]))
}

#[cfg(test)]
mod tests {
    use super::*;
    use mahoro_common::constant::DnsMode;

    #[test]
    fn fallback_nameserver_addresses_seed_list_fakeip_filters_and_warn_on_invalid_domains() {
        let mut raw = RawConfig::default();
        raw.dns.enhanced_mode = DnsMode::FakeIp;
        raw.dns.fake_ip_filter.clear();
        let sites = Arc::new(GeoSiteRules::new(
            &raw,
            Path::new("."),
            Arc::new(crate::geo_rules::GeoLoader::new(&raw)),
        ));
        let providers = RuleProviders::new();
        let (_, addresses) = parse_nameservers_with_addresses(
            [
                "system",
                "dhcp://system",
                "dhcp://ifname",
                "et://fallback.test",
                "et://+.fbwild.test",
                "et://192.0.2.5",
                "https://example.test/a..b",
            ],
            false,
        )
        .unwrap();

        let mut warnings = Vec::new();
        let filter = fakeip_filter(&raw, &addresses, &sites, &providers, &mut |message| {
            warnings.push(message);
        })
        .unwrap();
        assert!(filter.should_skip("fallback.test"));
        assert!(filter.should_skip("sub.fbwild.test"));
        assert!(filter.should_skip("ifname"));
        assert!(!filter.should_skip("192.0.2.5"));
        assert!(!filter.should_skip("other.test"));
        assert_eq!(
            warnings,
            [
                r#"skip fallback nameserver in fake-ip filter: invalid domain "": domain is empty"#,
                r#"skip fallback nameserver in fake-ip filter: invalid domain "https://example.test:443/a..b": label 3 is empty"#,
            ]
        );

        raw.dns.fake_ip_filter_mode = "whitelist".to_owned();
        warnings.clear();
        let whitelist = fakeip_filter(&raw, &addresses, &sites, &providers, &mut |message| {
            warnings.push(message);
        })
        .unwrap();
        assert!(!whitelist.should_skip("fallback.test"));
        assert!(!whitelist.should_skip("sub.fbwild.test"));
        assert!(whitelist.should_skip("other.test"));
        assert_eq!(warnings.len(), 2);

        raw.dns.fake_ip_filter_mode = "rule".to_owned();
        warnings.clear();
        let rule_filter = fakeip_filter(&raw, &addresses, &sites, &providers, &mut |message| {
            warnings.push(message);
        })
        .unwrap();
        assert!(!rule_filter.should_skip("fallback.test"));
        assert!(warnings.is_empty());
    }
}
