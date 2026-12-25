//! Static & wildcard `hosts` lookup table plus system `/etc/hosts` loader.
//!
//! Ported from `reference/mihomo/component/resolver/hosts/hosts.go` and `dns/hosts.go`.

use std::collections::HashMap;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Mutex, RwLock};
use std::time::{Duration, Instant, SystemTime};

use foldhash::fast::RandomState as FastRandomState;
use mahoro_common::metadata::ScopedIpv6;
use mahoro_rules::trie::{DomainError, DomainTrie};

/// Maximum age before re-stating the system hosts file (matches `cacheMaxAge = 5s`).
const SYSTEM_HOSTS_MAX_AGE: Duration = Duration::from_secs(5);

/// A single resolved value in a `hosts:` entry: either a literal IP or a CNAME domain alias.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HostValue {
    /// Static IPv4 or IPv6 address.
    Ip(IpAddr),
    /// An IPv6 address with its local interface zone retained for dialing.
    ScopedIpv6(ScopedIpv6),
    /// Domain alias (`hosts: { 'a.example': 'b.example' }`).
    Domain(String),
}

impl HostValue {
    /// Returns the address bytes without any local zone.
    #[must_use]
    pub fn ip(&self) -> Option<IpAddr> {
        match self {
            Self::Ip(ip) => Some(*ip),
            Self::ScopedIpv6(scope) => Some(scope.address.into()),
            Self::Domain(_) => None,
        }
    }

    /// Parses a string as a literal IP if possible, otherwise as a domain alias.
    #[must_use]
    pub fn parse(raw: &str) -> Self {
        let trimmed = raw.trim();
        if let Ok(ip) = trimmed.parse::<IpAddr>() {
            Self::Ip(ip)
        } else {
            Self::Domain(trimmed.trim_end_matches('.').to_ascii_lowercase())
        }
    }
}

#[derive(Debug, Default)]
struct HostOverrides {
    module: Option<DomainTrie<Vec<HostValue>>>,
    #[cfg(feature = "embed")]
    configured: Option<DomainTrie<Vec<HostValue>>>,
}

/// Combined custom YAML `hosts:` trie plus optional cached system `/etc/hosts` lookup.
#[derive(Debug)]
pub struct HostsTable {
    trie: DomainTrie<Vec<HostValue>>,
    has_entries: bool,
    has_overlay: AtomicBool,
    overlay: RwLock<HostOverrides>,
    use_system_hosts: bool,
    system_hosts: Mutex<SystemHostsCache>,
}

impl Default for HostsTable {
    fn default() -> Self {
        Self::new(true)
    }
}

impl HostsTable {
    /// Creates an empty [`HostsTable`], optionally backed by the OS hosts file.
    #[must_use]
    pub fn new(use_system_hosts: bool) -> Self {
        Self {
            trie: DomainTrie::new(),
            has_entries: false,
            has_overlay: AtomicBool::new(false),
            overlay: RwLock::default(),
            use_system_hosts,
            system_hosts: Mutex::new(SystemHostsCache::new(default_system_hosts_path())),
        }
    }

    /// Creates a [`HostsTable`] backed by a custom system hosts file path (useful for tests).
    #[must_use]
    pub fn with_system_hosts_path(path: impl Into<PathBuf>, use_system_hosts: bool) -> Self {
        Self {
            trie: DomainTrie::new(),
            has_entries: false,
            has_overlay: AtomicBool::new(false),
            overlay: RwLock::default(),
            use_system_hosts,
            system_hosts: Mutex::new(SystemHostsCache::new(path.into())),
        }
    }

    /// Returns `true` when no static entries, dynamic overlays, or system hosts are active.
    #[must_use]
    #[inline]
    pub fn is_empty_fast(&self) -> bool {
        !self.has_entries && !self.use_system_hosts && !self.has_overlay.load(Ordering::Acquire)
    }

    /// Returns `true` when either static entries or a dynamic overlay/configured table is present.
    #[must_use]
    #[inline]
    pub fn has_configured_entries(&self) -> bool {
        self.has_entries || self.has_overlay.load(Ordering::Acquire)
    }

    /// Atomically replaces the dynamic host override overlay (used by third-party MITM modules).
    ///
    /// Passing an empty iterator clears any previously installed overlay entries.
    pub fn set_overlay(&self, entries: impl IntoIterator<Item = (String, Vec<HostValue>)>) {
        let mut trie = DomainTrie::new();
        let mut count = 0usize;
        for (pattern, values) in entries {
            let trimmed = pattern.trim().trim_end_matches('.');
            if trimmed.is_empty() || values.is_empty() {
                continue;
            }
            if trie.insert(trimmed, values).is_ok() {
                count += 1;
            }
        }
        let next = (count > 0).then_some(trie);
        let mut guard = self
            .overlay
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.module = next;
        #[cfg(feature = "embed")]
        let active = guard.module.is_some() || guard.configured.is_some();
        #[cfg(not(feature = "embed"))]
        let active = guard.module.is_some();
        self.has_overlay.store(active, Ordering::Release);
    }

    /// 校验别名时可直接借用静态表。发布后把它移入动态槽，首次热更新也能释放旧表。
    #[cfg(feature = "embed")]
    pub(crate) fn enable_updates(&mut self) {
        self.overlay
            .get_mut()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .configured = Some(std::mem::take(&mut self.trie));
        self.has_entries = false;
        self.has_overlay.store(true, Ordering::Release);
    }

    #[cfg(feature = "embed")]
    pub(crate) fn replace_configured(&self, next: Self) {
        let old = self
            .overlay
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .configured
            .replace(next.trie);
        self.has_overlay.store(true, Ordering::Release);
        drop(old);
    }

    /// Inserts a custom host mapping pattern (exact, `*.`, `.`, `+.`) into the trie.
    pub fn insert(&mut self, pattern: &str, values: Vec<HostValue>) -> Result<(), DomainError> {
        self.insert_pattern(pattern.trim_end_matches('.'), values)
    }

    /// Inserts a configured pattern with the domain trie's original validation.
    pub fn insert_pattern(
        &mut self,
        pattern: &str,
        values: Vec<HostValue>,
    ) -> Result<(), DomainError> {
        self.trie.insert(pattern, values)?;
        self.has_entries = true;
        Ok(())
    }

    /// Inserts a single IP or domain alias for `pattern`.
    pub fn insert_str(&mut self, pattern: &str, value: &str) -> Result<(), DomainError> {
        self.insert(pattern, vec![HostValue::parse(value)])
    }

    /// Looks up `host` in custom hosts first, then system `/etc/hosts` if enabled.
    #[must_use]
    pub fn lookup(&self, host: &str) -> Option<Vec<HostValue>> {
        if self.is_empty_fast() {
            return None;
        }
        let normalized = host.trim_end_matches('.');
        self.lookup_configured(normalized)
            .or_else(|| self.lookup_system(normalized))
    }

    pub(crate) fn lookup_system(&self, normalized: &str) -> Option<Vec<HostValue>> {
        if self.use_system_hosts
            && let Ok(mut cache) = self.system_hosts.lock()
        {
            let ips = cache.lookup_host(normalized)?;
            return Some(ips.iter().copied().map(HostValue::Ip).collect());
        }
        None
    }

    pub(crate) fn lookup_configured(&self, host: &str) -> Option<Vec<HostValue>> {
        self.with_configured(host, |values| values.to_vec())
    }

    pub(crate) fn with_configured<T>(
        &self,
        host: &str,
        read: impl FnOnce(&[HostValue]) -> T,
    ) -> Option<T> {
        if !self.has_overlay.load(Ordering::Acquire) {
            if !self.has_entries {
                return None;
            }
            return self.trie.search(host).map(|values| read(values));
        }
        let overrides = self
            .overlay
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(values) = overrides.module.as_ref().and_then(|trie| trie.search(host)) {
            return Some(read(values));
        }
        #[cfg(feature = "embed")]
        let trie = overrides.configured.as_ref().unwrap_or(&self.trie);
        #[cfg(not(feature = "embed"))]
        let trie = &self.trie;
        trie.search(host).map(|values| read(values))
    }

    /// Returns the immediate alias in the static configured hosts table, if present.
    pub fn configured_alias(&self, host: &str) -> Option<&str> {
        match self.trie.search(host)?.as_slice() {
            [HostValue::Domain(alias)] => Some(alias),
            _ => None,
        }
    }

    /// Returns the immediate alias from the dynamic overlay or static hosts table.
    ///
    /// When the dynamic overlay matches `host`, it is authoritative: a non-alias
    /// overlay entry (such as an IP address) shadows any static alias and returns `None`.
    #[must_use]
    pub fn configured_alias_owned(&self, host: &str) -> Option<String> {
        if !self.has_configured_entries() {
            return None;
        }
        self.with_configured(host, |values| match values {
            [HostValue::Domain(alias)] => Some(alias.clone()),
            _ => None,
        })?
    }

    /// Reverse-looks up hostnames associated with `ip` in the system hosts file.
    #[must_use]
    pub fn lookup_addr(&self, ip: IpAddr) -> Vec<String> {
        if !self.use_system_hosts {
            return Vec::new();
        }
        self.system_hosts
            .lock()
            .map(|mut cache| cache.lookup_addr(ip))
            .unwrap_or_default()
    }
}

#[derive(Debug)]
struct SystemHostsCache {
    path: PathBuf,
    by_name: HashMap<String, Vec<IpAddr>, FastRandomState>,
    by_addr: HashMap<IpAddr, Vec<String>, FastRandomState>,
    expires_at: Option<Instant>,
    mtime: Option<SystemTime>,
    size: u64,
}

impl SystemHostsCache {
    fn new(path: PathBuf) -> Self {
        Self {
            path,
            by_name: HashMap::with_hasher(FastRandomState::default()),
            by_addr: HashMap::with_hasher(FastRandomState::default()),
            expires_at: None,
            mtime: None,
            size: 0,
        }
    }

    fn refresh(&mut self) {
        let now = Instant::now();
        if let Some(exp) = self.expires_at
            && now < exp
            && !self.by_name.is_empty()
        {
            return;
        }

        let meta = std::fs::metadata(&self.path).ok();
        let mtime = meta.as_ref().and_then(|m| m.modified().ok());
        let size = meta.as_ref().map_or(0, std::fs::Metadata::len);

        if meta.is_some() && self.mtime == mtime && self.size == size && self.expires_at.is_some() {
            self.expires_at = Some(now + SYSTEM_HOSTS_MAX_AGE);
            return;
        }

        let (by_name, by_addr) = parse_hosts_file(&self.path);
        self.by_name = by_name;
        self.by_addr = by_addr;
        self.mtime = mtime;
        self.size = size;
        self.expires_at = Some(now + SYSTEM_HOSTS_MAX_AGE);
    }

    fn lookup_host(&mut self, host: &str) -> Option<&[IpAddr]> {
        self.refresh();
        self.by_name
            .get(crate::resolver::lowercase(host).as_ref())
            .map(Vec::as_slice)
    }

    fn lookup_addr(&mut self, ip: IpAddr) -> Vec<String> {
        self.refresh();
        self.by_addr.get(&ip).cloned().unwrap_or_default()
    }
}

fn default_system_hosts_path() -> PathBuf {
    #[cfg(windows)]
    {
        PathBuf::from(r"C:\Windows\System32\drivers\etc\hosts")
    }
    #[cfg(not(windows))]
    {
        PathBuf::from("/etc/hosts")
    }
}

type ParsedHostsMaps = (
    HashMap<String, Vec<IpAddr>, FastRandomState>,
    HashMap<IpAddr, Vec<String>, FastRandomState>,
);

/// Parses an `/etc/hosts`-formatted file into forward and reverse maps.
fn parse_hosts_file(path: &Path) -> ParsedHostsMaps {
    let mut by_name: HashMap<String, Vec<IpAddr>, FastRandomState> =
        HashMap::with_hasher(FastRandomState::default());
    let mut by_addr: HashMap<IpAddr, Vec<String>, FastRandomState> =
        HashMap::with_hasher(FastRandomState::default());

    let Ok(contents) = std::fs::read_to_string(path) else {
        return (by_name, by_addr);
    };

    for raw_line in contents.lines() {
        let line = match raw_line.find('#') {
            Some(idx) => &raw_line[..idx],
            None => raw_line,
        };
        let mut fields = line.split_whitespace();
        let Some(ip_str) = fields.next() else {
            continue;
        };
        // Strip optional IPv6 zone identifier for pure IpAddr parsing.
        let ip_clean = ip_str.split('%').next().unwrap_or(ip_str);
        let Ok(ip) = ip_clean.parse::<IpAddr>() else {
            continue;
        };

        for host in fields {
            let abs = abs_domain_name(host);
            // Lookups already strip trailing dots. Store dotted names without
            // the absolute suffix, but keep "host." distinct from bare "host".
            let key = abs
                .strip_suffix('.')
                .filter(|name| name.contains('.'))
                .unwrap_or(&abs)
                .to_ascii_lowercase();
            by_addr.entry(ip).or_default().push(abs);
            let addrs = by_name.entry(key).or_default();
            if !addrs.contains(&ip) {
                addrs.push(ip);
            }
        }
    }

    (by_name, by_addr)
}

/// Matches Go's `absDomainName` heuristic (`hosts.go:304`): names containing a dot get a
/// trailing dot, while bare single-label names (like `localhost`) do not.
fn abs_domain_name(name: &str) -> String {
    if name.contains('.') && !name.ends_with('.') {
        format!("{name}.")
    } else {
        name.to_string()
    }
}

#[cfg(test)]
mod tests {
    use mahoro_common::atomic::AtomicU64;
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
    use std::sync::atomic::Ordering;

    use super::{HostValue, HostsTable};

    #[test]
    fn custom_trie_and_system_hosts_lookup() {
        static COUNTER: AtomicU64 = AtomicU64::new(0);
        let tmp = std::env::temp_dir().join(format!(
            "mahoro-hosts-test-{}-{}.txt",
            std::process::id(),
            COUNTER.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::write(
            &tmp,
            "# comment\n127.0.0.1 localhost local.dev fqdn.test. single.\n::1 localhost ip6.dev # inline comment\n",
        )
        .unwrap();

        let mut table = HostsTable::with_system_hosts_path(&tmp, true);
        table.insert_str("*.internal.test", "10.0.0.42").unwrap();
        table
            .insert_str("alias.test", "target.example.com")
            .unwrap();

        assert_eq!(
            table.lookup("api.internal.test"),
            Some(vec![HostValue::Ip(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 42)))])
        );
        assert_eq!(
            table.lookup("alias.test"),
            Some(vec![HostValue::Domain("target.example.com".to_string())])
        );
        assert_eq!(
            table.lookup("localhost"),
            Some(vec![
                HostValue::Ip(IpAddr::V4(Ipv4Addr::LOCALHOST)),
                HostValue::Ip(IpAddr::V6(Ipv6Addr::LOCALHOST)),
            ])
        );
        assert_eq!(
            table.lookup("LOCAL.DEV"),
            Some(vec![HostValue::Ip(IpAddr::V4(Ipv4Addr::LOCALHOST))])
        );
        assert_eq!(table.lookup("FQDN.test."), table.lookup("local.dev"));
        assert_eq!(table.lookup("single"), None);
        assert!(
            table
                .lookup_addr(IpAddr::V4(Ipv4Addr::LOCALHOST))
                .contains(&"local.dev.".to_string())
        );

        let _ = std::fs::remove_file(&tmp);
    }

    #[test]
    fn overlay_ip_shadows_static_domain_alias() {
        let mut table = HostsTable::new(false);
        table
            .insert_str("service.test", "legacy.alias.example")
            .unwrap();
        assert_eq!(
            table.configured_alias_owned("service.test").as_deref(),
            Some("legacy.alias.example")
        );

        // Module overlay mapping the same host to a literal IP must shadow the static alias.
        table.set_overlay([(
            "service.test".to_owned(),
            vec![HostValue::Ip(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 9)))],
        )]);
        assert_eq!(table.configured_alias_owned("service.test"), None);
        assert_eq!(
            table.lookup("service.test"),
            Some(vec![HostValue::Ip(IpAddr::V4(Ipv4Addr::new(
                198, 51, 100, 9
            )))])
        );

        // Clearing the overlay restores the static alias.
        table.set_overlay(std::iter::empty());
        assert_eq!(
            table.configured_alias_owned("service.test").as_deref(),
            Some("legacy.alias.example")
        );
    }
}
