use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU8, Ordering};
use std::sync::{Arc, OnceLock, Weak};

use mahoro_rules::provider::ProviderRules;

use crate::config::RawConfig;
use crate::dns_config::{Geodata, GeodataSettings, required_geodata};
use crate::geo_rules::{AsnRules, GeoIpRules, GeoRuleLists, GeoSiteRules};
use crate::tunnel::Tunnel;

/// The configured databases and matcher caches shared by routing, DNS and rule providers.
pub(crate) struct GeoRuntime {
    pub(crate) sites: Arc<GeoSiteRules>,
    pub(crate) ips: Arc<GeoIpRules>,
    pub(crate) asns: AsnRules,
    ip_database: Geodata,
    pub(crate) home: PathBuf,
    settings: GeodataSettings,
    used: AtomicU8,
    tunnel: OnceLock<Weak<Tunnel>>,
}

impl GeoRuntime {
    pub(crate) fn new(
        raw: &RawConfig,
        home: &Path,
        rules: &GeoRuleLists<'_>,
    ) -> Result<Self, String> {
        let sites = Arc::new(GeoSiteRules::new(raw, home));
        let ips = Arc::new(GeoIpRules::new(raw, home));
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
            settings: GeodataSettings::from(raw),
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
                if kind.update(&geo.settings, &geo.home, &tunnel).await? {
                    geo.invalidate(kind);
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
        let required = self.required(&GeoRuleLists::from_rules(&rules));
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
                Ok(true) => self.invalidate(kind),
                Ok(false) => (),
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
            ProviderRules::Classical(rules)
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

    fn invalidate(&self, kind: Geodata) {
        match kind {
            Geodata::GeoIp | Geodata::Mmdb => self.ips.invalidate(),
            Geodata::GeoSite => self.sites.invalidate(),
            Geodata::Asn => self.asns.invalidate(),
        }
    }
}
