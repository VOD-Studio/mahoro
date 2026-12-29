//! Construct the adapter graph once. A configuration test builds it before
//! listener and rule validation, and reloads retain eligible live devices.

use std::path::Path;
use std::sync::Arc;

use indexmap::IndexMap;
use indexmap::map::Entry;
use mahoro_outbound::adapter::ProxyAdapter;
use mahoro_outbound::group::{GroupPlan, build_proxy_groups_with_providers};
use mahoro_outbound::outbound::{DirectAdapter, RejectAdapter, parse_proxy_at};
use mahoro_outbound::provider::ProxySource;

use super::TunnelContinuity;
use crate::cache::CacheStore;
use crate::config::{ConfigError, RawConfig};
use crate::dial_proxy::validate_upstreams;
use crate::proxy_provider::{ProxyProvider, ProxyProviders};

pub(super) struct ProxyRegistry {
    pub(super) proxies: IndexMap<String, Arc<dyn ProxyAdapter>>,
    pub(super) providers: ProxyProviders,
}

impl Default for ProxyRegistry {
    fn default() -> Self {
        let mut proxies: IndexMap<String, Arc<dyn ProxyAdapter>> = IndexMap::new();
        proxies.insert("DIRECT".to_string(), Arc::new(DirectAdapter::new()));
        proxies.insert("REJECT".to_string(), Arc::new(RejectAdapter::reject()));
        proxies.insert(
            "REJECT-DROP".to_string(),
            Arc::new(RejectAdapter::reject_drop()),
        );
        proxies.insert("PASS".to_string(), Arc::new(RejectAdapter::pass()));
        proxies.insert(
            "COMPATIBLE".to_string(),
            Arc::new(DirectAdapter::compatible()),
        );
        proxies.insert(
            "PASS-RULE".to_string(),
            Arc::new(RejectAdapter::pass_rule()),
        );

        Self {
            proxies,
            providers: ProxyProviders::new(),
        }
    }
}

impl ProxyRegistry {
    pub(super) fn prepare(
        raw: &RawConfig,
        groups: Option<&GroupPlan>,
        cache: Option<&CacheStore>,
        continuity: Option<&TunnelContinuity<'_>>,
        home: &Path,
    ) -> Result<Self, ConfigError> {
        let mut registry = Self::default().proxies;
        registry.reserve(raw.proxies.len() + raw.proxy_groups.len() + 1);
        for pmap in &raw.proxies {
            let adapter = match continuity.and_then(|current| current.preserved_proxy(pmap, raw)) {
                Some(adapter) => adapter,
                None => parse_proxy_at(pmap, home)
                    .map_err(|error| ConfigError::from_proxy(pmap, error))?,
            };
            let Entry::Vacant(entry) = registry.entry(adapter.name().to_owned()) else {
                return Err(format!("proxy {} is the duplicate name", adapter.name()).into());
            };
            entry.insert(adapter);
        }
        let saved_selected = cache
            .and_then(|cache| cache.selected_map_for(raw.profile.store_selected).ok())
            .unwrap_or_default();
        let mut proxy_providers = ProxyProviders::new();
        for (name, definition) in &raw.proxy_providers {
            if name == "default" {
                return Err("can not defined a provider called `default`".into());
            }
            let provider = ProxyProvider::from_config(name, definition, home).map_err(|error| {
                let message = format!("parse proxy provider {name} error: {error}");
                match error {
                    ConfigError::NativeProfile(_) => ConfigError::NativeProfile(message),
                    ConfigError::ReferenceDiagnostic(_) => {
                        ConfigError::ReferenceDiagnostic(message)
                    }
                    _ => ConfigError::Validation(message),
                }
            })?;
            proxy_providers.insert(name.clone(), Arc::new(provider));
        }
        let sources = proxy_providers
            .iter()
            .map(|(name, provider)| (name.clone(), provider.clone() as Arc<dyn ProxySource>))
            .collect();
        let compatible = match groups {
            Some(plan) => plan.build(&mut registry, &saved_selected, &sources),
            None => build_proxy_groups_with_providers(
                &raw.proxy_groups,
                &mut registry,
                &saved_selected,
                &sources,
            ),
        }
        .map_err(ConfigError::ReferenceDiagnostic)?;
        for (name, group) in compatible {
            proxy_providers.insert(
                name.clone(),
                Arc::new(ProxyProvider::compatible(name, group)),
            );
        }
        validate_upstreams(&registry).map_err(ConfigError::ReferenceDiagnostic)?;
        Ok(Self {
            proxies: registry,
            providers: proxy_providers,
        })
    }
}
