//! Configuration-driven [`Tunnel`] construction, reload continuity, and hot runtime updates.

use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::Ordering;

use indexmap::IndexMap;
use mahoro_common::constant::DnsMode;
use mahoro_common::structure::DynValue;
use mahoro_dns::fakeip::FakeIpPool;
use mahoro_dns::resolver::{CacheAlgorithm, DnsResolver, ResolverConfig};
use mahoro_net::dialer::{DialOptions, Dialer};
use mahoro_outbound::adapter::{ProxyAdapter, ProxyType};
use mahoro_rules::rule::parser::parse_rule_line;
use mahoro_rules::rule::{CompiledRuleTable, RuleRef, RuleWrapper};
use mahoro_transport::tlsmirror::enrollment;
use tokio::sync::watch;

use crate::cache::CacheStore;
use crate::config::{ConfigError, RawConfig, ValidatedConfig};
use crate::geo_rules::GeoRuleLists;
use crate::geo_runtime::GeoRuntime;
#[cfg(feature = "embed")]
use crate::resource::http::HttpSettings;
use crate::rule_provider::{RuleProvider, RuleProviders};
use crate::sniffer::Sniffer;
use crate::stats::ConnectionManager;

use super::Tunnel;
use super::dns_route::DnsRoute;
use super::registry::ProxyRegistry;

/// 只在宿主持久化成功后提交；丢弃候选不会改变正在运行的隧道。
#[cfg(feature = "embed")]
#[must_use]
pub struct RuntimeUpdate {
    tunnel: Arc<Tunnel>,
    dns: mahoro_dns::resolver::ResolverUpdate,
    ipv6: bool,
    client_ipv6: bool,
    tcp_concurrent: bool,
    unified_delay: bool,
    dialer: Arc<Dialer>,
    http: Option<Arc<HttpSettings>>,
    loader: mahoro_rules::geodata::loader::LoaderKind,
}

#[cfg(feature = "embed")]
impl RuntimeUpdate {
    pub fn apply(self) {
        let tunnel = self.tunnel;
        tunnel.resolver.apply_runtime_update(self.dns);
        if let Some(watchdog) = tunnel.watchdog() {
            watchdog.reapply();
        }
        tunnel.resolver.set_ipv6(self.ipv6);
        tunnel.resolver.set_bootstrap_ipv6(self.ipv6);
        tunnel.resolver.set_client_ipv6(self.client_ipv6);
        tunnel.resolver.set_tcp_concurrent(self.tcp_concurrent);
        tunnel
            .proxy_dialer
            .unified_delay
            .store(self.unified_delay, Ordering::Release);
        *tunnel
            .dialer
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = self.dialer;
        if let Some(http) = self.http {
            tunnel.provider_http.store(http);
        }
        if let Some(geo) = &tunnel.geo {
            geo.settings.loader.set(self.loader);
        }
    }
}

fn validate_fakeip_ranges(raw: &RawConfig) -> Result<(), String> {
    if raw.dns.uses_fake_ip()
        && raw.dns.fake_ip_range.is_empty()
        && raw.dns.fake_ip_range6.is_empty()
    {
        return Err(
            "disallow `fake-ip-range` and `fake-ip-range6` both empty with fake-ip mode".into(),
        );
    }
    Ok(())
}

fn fakeip_pool(
    raw: &RawConfig,
    cache: Option<&Arc<CacheStore>>,
    ipv6: bool,
) -> Result<Option<Arc<FakeIpPool>>, String> {
    let cidr = if ipv6 {
        &raw.dns.fake_ip_range6
    } else {
        &raw.dns.fake_ip_range
    };
    if !raw.dns.uses_fake_ip() || cidr.is_empty() {
        return Ok(None);
    }
    if !raw.dns.enable {
        FakeIpPool::validate_range(cidr).map_err(|error| error.to_string())?;
        return Ok(None);
    }
    let pool = match cache {
        Some(cache) if raw.profile.store_fake_ip => {
            FakeIpPool::persistent(cidr, cache.persistent_fakeip(ipv6))
        }
        _ => FakeIpPool::new_randomized(cidr, 1000),
    };
    pool.map(|pool| Some(Arc::new(pool)))
        .map_err(|error| error.to_string())
}

pub(super) enum TunnelContinuity<'a> {
    ConfigTest {
        proxies: Box<ProxyRegistry>,
        warn: &'a mut dyn FnMut(String),
        validation_only: bool,
    },
    New(Arc<ConnectionManager>),
    Reload {
        tunnel: &'a Tunnel,
        raw: &'a RawConfig,
    },
}

impl TunnelContinuity<'_> {
    pub(super) fn preserved_proxy(
        &self,
        definition: &IndexMap<String, DynValue>,
        next_raw: &RawConfig,
    ) -> Option<Arc<dyn ProxyAdapter>> {
        let Self::Reload { tunnel, raw } = self else {
            return None;
        };
        if !mahoro_outbound::TAILSCALE_ENABLED {
            return None;
        }
        if raw.tls.custom_certificates != next_raw.tls.custom_certificates
            || raw.routing_mark != next_raw.routing_mark
            || raw.interface_name != next_raw.interface_name
        {
            return None;
        }
        let Some(DynValue::String(name)) = definition.get("name") else {
            return None;
        };
        let previous = tunnel
            .get_proxy(name)
            .filter(|proxy| proxy.proxy_type() == ProxyType::Tailscale)?;
        raw.proxies
            .iter()
            .any(|entry| entry == definition)
            .then_some(previous)
    }
}

impl Tunnel {
    /// Constructs a live [`Tunnel`] from a parsed mihomo [`RawConfig`].
    pub fn from_raw_config(
        raw: &RawConfig,
        cache: Option<Arc<CacheStore>>,
    ) -> Result<Arc<Self>, String> {
        let rules = raw
            .rules
            .iter()
            .map(|line| parse_rule_line(line, None).map_err(|e| format!("rule `{line}`: {e}")))
            .collect::<Result<_, _>>()?;
        Self::build(
            raw,
            rules,
            None,
            cache,
            TunnelContinuity::New(ConnectionManager::new()),
            Path::new("."),
            &mut |_| {},
        )
        .map_err(|error| error.to_string())
    }

    /// Rebuilds the routing tables while preserving the daemon's active connections and counters.
    pub fn from_validated_config(
        config: &ValidatedConfig,
        cache: Option<Arc<CacheStore>>,
        stats: Arc<ConnectionManager>,
    ) -> Result<Arc<Self>, String> {
        Self::from_validated_config_at(config, cache, stats, Path::new("."))
    }

    pub fn from_validated_config_at(
        config: &ValidatedConfig,
        cache: Option<Arc<CacheStore>>,
        stats: Arc<ConnectionManager>,
        home: &Path,
    ) -> Result<Arc<Self>, String> {
        Self::from_validated_config_at_with_diagnostic(config, cache, stats, home)
            .map_err(|error| error.to_string())
    }

    /// 同步报告冷启动各阶段的起点，不传配置内容，调用者负责计时。
    #[cfg(feature = "embed")]
    pub fn from_validated_config_at_observed(
        config: &ValidatedConfig,
        cache: Option<Arc<CacheStore>>,
        stats: Arc<ConnectionManager>,
        home: &Path,
        begin: &mut dyn FnMut(&'static str),
    ) -> Result<Arc<Self>, String> {
        Self::build(
            &config.raw,
            config.rules.clone(),
            Some(config),
            cache,
            TunnelContinuity::New(stats),
            home,
            begin,
        )
        .map_err(|error| error.to_string())
    }

    /// Builds routing tables with typed configuration diagnostics for compatibility dispatch.
    pub fn from_validated_config_at_with_diagnostic(
        config: &ValidatedConfig,
        cache: Option<Arc<CacheStore>>,
        stats: Arc<ConnectionManager>,
        home: &Path,
    ) -> Result<Arc<Self>, ConfigError> {
        Self::from_validated_config_with(config, cache, TunnelContinuity::New(stats), home)
    }

    /// Validate a replacement against its own proxy and provider definitions,
    /// reusing immutable rule patterns from the active generation where possible.
    pub fn parse_reload_at(&self, buf: &[u8], home: &Path) -> Result<ValidatedConfig, ConfigError> {
        let previous = self.rules.load_full();
        crate::config::parse_with_home(buf, Some(home), Some(previous.as_ref()), &mut |_| Ok(()))
    }

    /// Rebuilds the live tunnel and retains unchanged named Tailscale devices.
    pub fn reload_validated_config_at(
        config: &ValidatedConfig,
        cache: Option<Arc<CacheStore>>,
        previous: &Self,
        previous_raw: &RawConfig,
        home: &Path,
    ) -> Result<Arc<Self>, String> {
        Self::from_validated_config_with(
            config,
            cache,
            TunnelContinuity::Reload {
                tunnel: previous,
                raw: previous_raw,
            },
            home,
        )
        .map_err(|error| error.to_string())
    }

    fn from_validated_config_with(
        config: &ValidatedConfig,
        cache: Option<Arc<CacheStore>>,
        continuity: TunnelContinuity<'_>,
        home: &Path,
    ) -> Result<Arc<Self>, ConfigError> {
        Self::build(
            &config.raw,
            config.rules.clone(),
            Some(config),
            cache,
            continuity,
            home,
            &mut |_| {},
        )
    }

    /// Checks whether configured rules or DNS filters need external geodata.
    #[must_use]
    pub fn needs_geodata(config: &ValidatedConfig) -> bool {
        crate::dns_config::needs_geodata(&config.raw, &GeoRuleLists::from_rules(config.all_rules()))
            || config
                .raw
                .rule_providers
                .values()
                .any(RuleProvider::payload_uses_geodata)
    }

    /// Prepares geodata before activating the configured tunnel.
    pub async fn prepare_geodata(config: &ValidatedConfig, home: &Path) -> Result<(), String> {
        crate::dns_config::prepare_geodata(
            &config.raw,
            home,
            &GeoRuleLists::from_rules(config.all_rules()),
        )
        .await
    }

    pub(super) fn build(
        raw: &RawConfig,
        rules: Vec<RuleRef>,
        validated: Option<&ValidatedConfig>,
        cache: Option<Arc<CacheStore>>,
        continuity: TunnelContinuity<'_>,
        home: &Path,
        begin: &mut dyn FnMut(&'static str),
    ) -> Result<Arc<Self>, ConfigError> {
        let sub_rules = validated.map(|config| &config.sub_rules);
        let mode = raw.mode;
        let stats = match &continuity {
            TunnelContinuity::ConfigTest { .. } => ConnectionManager::new(),
            TunnelContinuity::New(stats) => stats.clone(),
            TunnelContinuity::Reload { tunnel, .. } => tunnel.stats().clone(),
        };
        let trace_reload = matches!(continuity, TunnelContinuity::Reload { .. });
        let trace_config = if raw.connection_trace.enable || trace_reload {
            Some(
                raw.connection_trace
                    .to_trace_config()
                    .map_err(ConfigError::from)?,
            )
        } else {
            None
        };
        let previous_rules = match &continuity {
            TunnelContinuity::Reload { tunnel, .. } => Some(tunnel.rules.load_full()),
            _ => None,
        };
        #[cfg(feature = "embed")]
        let previous = match &continuity {
            TunnelContinuity::Reload { tunnel, raw } => Some((*tunnel, *raw)),
            _ => None,
        };
        let mut stderr = |message: String| eprintln!("{message}");
        begin("proxy_graph");
        let (registry, warn, validation_only): (_, &mut dyn FnMut(String), _) = match continuity {
            TunnelContinuity::ConfigTest {
                proxies,
                warn,
                validation_only,
            } => (*proxies, warn, validation_only),
            lifecycle => (
                ProxyRegistry::prepare(
                    raw,
                    validated.map(|config| &config.proxy_groups),
                    cache.as_deref(),
                    Some(&lifecycle),
                    home,
                )?,
                &mut stderr,
                false,
            ),
        };
        begin("geo");
        let geo_rules = GeoRuleLists::from_rules(
            rules
                .iter()
                .chain(sub_rules.into_iter().flat_map(|map| map.values().flatten())),
        );
        let geo = Arc::new(GeoRuntime::new(raw, home, &geo_rules)?);

        begin("rule_definitions");
        let mut rule_providers = RuleProviders::with_capacity(raw.rule_providers.len());
        let rule_provider_updates = watch::Sender::new(());
        for (name, definition) in &raw.rule_providers {
            #[cfg(feature = "embed")]
            if let Some((tunnel, old)) = previous
                && !tunnel.provider_tasks.is_stopped()
                && tunnel.geo.as_ref().is_some_and(|geo| geo.home == home)
                && old.rule_providers.get(name) == Some(definition)
                && let Some(provider) = tunnel.rule_providers.get(name)
                && provider.reusable()
            {
                rule_providers.insert(name.clone(), provider.clone());
                continue;
            }
            let provider = RuleProvider::from_config(
                name,
                definition,
                home,
                geo.clone(),
                rule_provider_updates.clone(),
            )?;
            rule_providers.insert(name.clone(), Arc::new(provider));
        }
        begin("dns");
        let hosts = crate::hosts_config::parse_hosts(raw, &mut *warn)?;
        // Keep the same diagnostic priority for primary, fallback, policy,
        // proxy, direct and bootstrap resolvers as config.parseDNS.
        let nameservers = crate::dns_config::primary_nameservers(&raw.dns)?;
        let (fallback_nameservers, fallback_addresses) =
            crate::dns_config::parse_nameservers_with_addresses(
                raw.dns.fallback.iter().map(String::as_str),
                raw.dns.respect_rules,
            )?;
        let policy = crate::dns_config::nameserver_policy(
            &geo.sites,
            &rule_providers,
            &raw.dns.nameserver_policy,
            "dns.nameserver-policy",
            raw.dns.respect_rules,
        )?;
        let proxy_nameservers = crate::dns_config::parse_nameservers(
            raw.dns.proxy_server_nameserver.iter().map(String::as_str),
            false,
        )?;
        let proxy_policy = crate::dns_config::nameserver_policy(
            &geo.sites,
            &rule_providers,
            &raw.dns.proxy_server_nameserver_policy,
            "dns.proxy-server-nameserver-policy",
            false,
        )?;
        if proxy_nameservers.is_empty() && !raw.dns.proxy_server_nameserver_policy.is_empty() {
            return Err("disallow empty `proxy-server-nameserver` when `proxy-server-nameserver-policy` is set".into());
        }
        let direct_nameservers = crate::dns_config::parse_nameservers(
            raw.dns.direct_nameserver.iter().map(String::as_str),
            false,
        )?;
        let default_nameservers = crate::dns_config::bootstrap_nameservers(&raw.dns)?;
        raw.dns.validate_fake_ip_prefixes()?;
        let response_rules =
            crate::dns_config::response::compile(&raw.dns, &geo.sites, &rule_providers)?;
        let fakeip_filter = crate::dns_config::fakeip_filter(
            raw,
            &fallback_addresses,
            &geo.sites,
            &rule_providers,
            warn,
        )?;
        let dns_mode = if raw.dns.enable {
            raw.dns.enhanced_mode
        } else {
            DnsMode::Normal
        };
        validate_fakeip_ranges(raw)?;
        let fakeip_v4 = fakeip_pool(raw, cache.as_ref(), false)?;
        let fakeip_v6 = fakeip_pool(raw, cache.as_ref(), true)?;
        // parseDNS validates fallback filters only after policy and FakeIP.
        let fallback =
            crate::dns_config::fallback(fallback_nameservers, raw, &geo.sites, &geo.ips)?;
        let fallback = if raw.dns.enable {
            Arc::new(fallback)
        } else {
            Arc::default()
        };
        let dialer = Self::dialer_for(raw);
        let dns = ResolverConfig {
            mode: dns_mode,
            ipv6: raw.ipv6,
            client_ipv6: !raw.dns.enable || raw.dns.ipv6,
            ipv6_timeout: std::time::Duration::from_millis(raw.dns.ipv6_timeout.into()),
            bootstrap_ipv6: raw.ipv6,
            prefer_h3: raw.dns.prefer_h3,
            tcp_concurrent: raw.tcp_concurrent,
            nameservers,
            fallback,
            default_nameservers,
            policy: Arc::new(policy),
            hosts: Arc::new(hosts),
            use_hosts: raw.dns.use_hosts,
            fakeip_v4,
            fakeip_v6,
            fakeip_filter,
            fakeip_disable_mapping: raw.dns.fake_ip_disable_mapping,
            fakeip_ttl: raw.dns.fake_ip_ttl,
            cache_max_size: raw.dns.cache_max_size,
            cache_algorithm: match raw.dns.cache_algorithm.as_str() {
                "arc" => CacheAlgorithm::Arc,
                _ => CacheAlgorithm::Lru,
            },
            tls_options: crate::dns_config::tls_options(raw),
            dial_options: dialer.default_options().clone(),
            ..Default::default()
        };
        let resolver = if raw.dns.enable {
            DnsResolver::new(dns)
                .with_response_rules(response_rules)
                .with_proxy_server(proxy_nameservers, proxy_policy)
                .with_direct(direct_nameservers, raw.dns.direct_nameserver_follow_policy)
        } else {
            DnsResolver::new_system_default(dns)
        };
        let resolver = Arc::new(resolver);
        begin("routing");
        let mut tunnel = Self::with_registry(
            mode,
            resolver,
            dialer,
            stats,
            cache,
            registry,
            geo.settings.http.clone(),
        );
        tunnel
            .proxy_dialer
            .unified_delay
            .store(raw.unified_delay, Ordering::Release);
        tunnel
            .find_process_mode
            .store(raw.find_process_mode as u8, Ordering::Release);
        tunnel.geo = Some(geo.clone());
        tunnel
            .proxy_dialer
            .custom_trust_certificates
            .get_or_init(|| raw.tls.custom_certificates.clone());
        tunnel.sniffer = Sniffer::new(&raw.sniffer, &geo, &rule_providers)?;
        tunnel.rule_providers = rule_providers;
        tunnel.rule_provider_updates = rule_provider_updates;
        // All fallible checks, including geodata and sniffer filters, are complete.
        // Dry-run provider payloads use their own GeoRuntime without routing.
        if validation_only {
            return Ok(Arc::new(tunnel));
        }
        #[cfg(feature = "embed")]
        {
            if let Some((previous, _)) = previous {
                tunnel.previous_providers = Arc::downgrade(&previous.provider_tasks);
            }
            tunnel.dns_rule_providers = crate::dns_config::dns_rule_providers(&raw.dns);
            tunnel.rule_load_order = super::providers::rule_load_order(
                &tunnel.dns_rule_providers,
                &tunnel.rule_providers,
                &rules,
            );
        }
        tunnel.sub_rules = sub_rules.cloned().unwrap_or_default();
        tunnel.enrollment_routes = validated
            .into_iter()
            .flat_map(|config| &config.named_proxy)
            .filter_map(|proxy| {
                let mirror = proxy.tlsmirror.as_ref()?;
                mirror.connection_enrolment.as_ref()?;
                let key = mirror.carrier.primary_key().ok()?;
                let host = enrollment::server_host(&enrollment::server_identifier(&key));
                Some((proxy.listener.name.clone(), (host, key)))
            })
            .collect();
        tunnel.set_sniffer_enabled(raw.sniffer.enable);
        tunnel.notes = raw.connection_notes.then(Arc::default);

        let wrapped = rules
            .into_iter()
            .map(|rule| Arc::new(RuleWrapper::new(rule)))
            .collect();
        tunnel.rules.store(Arc::new(CompiledRuleTable::compile(
            wrapped,
            previous_rules.as_deref(),
        )));
        let tunnel = Arc::new(tunnel);
        if let Some(trace_config) = trace_config {
            tunnel.stats().traces().reconfigure_on_reload(trace_config);
        }
        if raw.dns.enable {
            tunnel
                .resolver
                .set_upstream_router(Arc::new(DnsRoute(Arc::downgrade(&tunnel))));
        }
        geo.attach(&tunnel);
        Ok(tunnel)
    }

    fn dialer_for(raw: &RawConfig) -> Arc<Dialer> {
        let mark = raw.effective_routing_mark() as u32;
        let options = DialOptions {
            interface_name: (!raw.interface_name.is_empty()).then(|| raw.interface_name.clone()),
            routing_mark: (mark != 0).then_some(mark),
            disable_keepalive: raw.disable_keep_alive,
            keepalive_idle: raw.keep_alive_idle,
            keepalive_interval: raw.keep_alive_interval,
            ..Default::default()
        };
        Arc::new(Dialer::new(options).with_tcp_concurrent(raw.tcp_concurrent))
    }

    /// 只接受同一配置的 hosts、主上游、IPv6、并发拨号、统一延迟、UA 和 Geo 加载策略。
    /// 宿主串行完成准备和提交；规则、策略、地址池范围或其他结构变化须完整重载。
    #[cfg(feature = "embed")]
    pub fn prepare_runtime_update(
        self: &Arc<Self>,
        raw: &RawConfig,
    ) -> Result<RuntimeUpdate, String> {
        let hosts = crate::hosts_config::parse_hosts(raw, |_| {})?;
        let servers = crate::dns_config::primary_nameservers(&raw.dns)?;
        raw.dns.validate_fake_ip_prefixes()?;
        validate_fakeip_ranges(raw)?;
        // 初次启动时 IPv6 可能关闭，首次打开才有 IPv6 地址段可供建池。
        let pool = if self.resolver.has_fakeip_v6_pool() {
            None
        } else {
            fakeip_pool(raw, self.cache.as_ref(), true)?
        };
        Ok(RuntimeUpdate {
            tunnel: self.clone(),
            dns: self.resolver.prepare_runtime_update(hosts, servers, pool),
            ipv6: raw.ipv6,
            client_ipv6: !raw.dns.enable || raw.dns.ipv6,
            tcp_concurrent: raw.tcp_concurrent,
            unified_delay: raw.unified_delay,
            dialer: Self::dialer_for(raw),
            http: (self.provider_http.load().agent != raw.global_ua)
                .then(|| Arc::new(HttpSettings::from(raw))),
            loader: mahoro_rules::geodata::loader::LoaderKind::parse(&raw.geodata_loader),
        })
    }

    /// Applies hot settings without discarding the live rules, proxy selections, or DNS cache.
    pub fn apply_runtime_settings(&self, raw: &RawConfig) {
        self.set_mode(raw.mode);
        self.proxy_dialer
            .unified_delay
            .store(raw.unified_delay, Ordering::Release);
        self.find_process_mode
            .store(raw.find_process_mode as u8, Ordering::Release);
        self.set_sniffer_enabled(raw.sniffer.enable);
        self.resolver.set_ipv6(raw.ipv6);
        self.resolver.set_bootstrap_ipv6(raw.ipv6);
        self.resolver
            .set_client_ipv6(!raw.dns.enable || raw.dns.ipv6);
        self.resolver.set_tcp_concurrent(raw.tcp_concurrent);
        let dialer = Self::dialer_for(raw);
        self.resolver
            .set_dial_options(dialer.default_options().clone());
        *self
            .dialer
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = dialer;
    }
}
