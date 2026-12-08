use std::collections::{BTreeSet, HashMap};
use std::path::{Path, PathBuf};
use std::sync::{Arc, RwLock};

use mahoro_common::constant::RuleType;
use mahoro_rules::geodata::loader::{LoaderKind, SiteMatcherKind, build_geosite_matcher_from_path};
use mahoro_rules::geodata::router::DomainMatcher;
use mahoro_rules::rule::{Rule, RuleRef};

use crate::config::RawConfig;
use crate::dns_config::Geodata;

pub(crate) struct GeoSiteRules {
    path: PathBuf,
    loader: LoaderKind,
    kind: SiteMatcherKind,
    matchers: RwLock<HashMap<String, Arc<dyn DomainMatcher>>>,
}

impl GeoSiteRules {
    pub(crate) fn new(raw: &RawConfig, home: &Path) -> Self {
        Self {
            path: Geodata::GeoSite.path(home),
            loader: LoaderKind::parse(&raw.geodata_loader),
            kind: SiteMatcherKind::parse(&raw.geosite_matcher),
            matchers: RwLock::default(),
        }
    }

    pub(crate) fn preload(&self, sites: BTreeSet<&str>) -> Result<(), String> {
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

    fn matcher(&self, site: &str) -> Result<Arc<dyn DomainMatcher>, String> {
        if let Some(matcher) = self
            .matchers
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get(site)
        {
            return Ok(matcher.clone());
        }
        let mut cache = self
            .matchers
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(matcher) = cache.get(site) {
            return Ok(matcher.clone());
        }
        let matcher = Arc::from(
            build_geosite_matcher_from_path(&self.path, site, self.loader, self.kind)
                .map_err(|error| format!("load GeoSite data error, {site}: {error}"))?,
        );
        cache.insert(site.to_owned(), Arc::clone(&matcher));
        Ok(matcher)
    }
}

pub(crate) fn lists<'a>(rules: impl IntoIterator<Item = &'a RuleRef>) -> BTreeSet<&'a str> {
    fn collect<'a>(rule: &'a dyn Rule, lists: &mut BTreeSet<&'a str>) {
        if rule.rule_type() == RuleType::GeoSite {
            lists.insert(rule.payload());
        }
        for child in rule.children() {
            collect(child.as_ref(), lists);
        }
    }

    let mut lists = BTreeSet::new();
    for rule in rules {
        collect(rule.as_ref(), &mut lists);
    }
    lists
}
