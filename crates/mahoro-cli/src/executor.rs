use std::io;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, SystemTime};

use mahoro_api::{ConfigChange, ConfigRuntime, Controller, RunningConfig};
use mahoro_common::constant::LogLevel;
use mahoro_common::structure::DynValue;
use mahoro_core::cache::CacheStore;
use mahoro_core::config::{RawConfig, RawTuicServer, ValidatedConfig};
use mahoro_core::core_update::CoreUpdate;
use mahoro_core::stats::ConnectionManager;
use mahoro_core::tunnel::Tunnel;
#[cfg(windows)]
use mahoro_inbound::runtime::rebind;
use mahoro_inbound::runtime::{
    self, Access, DnsListeners, ListenerTasks, NamedInbounds, TunnelListeners, listeners,
    named_proxy,
};
use mahoro_inbound::socks::SocksUdpSessions;
pub(crate) use mahoro_inbound::tls_files::read_reload_path;
use mahoro_outbound::adapter::BoxFuture;
use tokio::sync::{Mutex, mpsc, watch};
use tokio::time::{Instant, MissedTickBehavior};

#[cfg(target_os = "linux")]
use crate::firewall::Firewall;

mod tun;

pub enum ConfigSource {
    File(PathBuf),
    Bytes(Vec<u8>),
}

impl ConfigSource {
    pub fn read(&self) -> io::Result<Vec<u8>> {
        match self {
            Self::File(path) => crate::read_config_file(path),
            Self::Bytes(bytes) => Ok(bytes.clone()),
        }
    }
}

struct Live {
    running: RunningConfig,
    access: Arc<Access>,
    sniffing_configured: bool,
}

impl Live {
    fn new(raw: impl Into<Arc<RawConfig>>, tunnel: Arc<Tunnel>) -> Result<Self, String> {
        let raw = raw.into();
        let sniffing_configured = raw.sniffer.enable;
        let access = Arc::new(Access::new(&raw)?);
        Ok(Self {
            running: RunningConfig { raw, tunnel },
            access,
            sniffing_configured,
        })
    }
}

fn logs(sender: &mpsc::Sender<(LogLevel, String)>) -> runtime::Logs<'_> {
    runtime::Logs {
        sender,
        fallback: crate::log_line,
    }
}

struct ListenerState {
    tasks: ListenerTasks,
    shutting_down: bool,
}

#[derive(Clone)]
pub struct Executor {
    live: Arc<watch::Sender<Arc<Live>>>,
    service: runtime::Live,
    listeners: Arc<Mutex<ListenerState>>,
    udp_sessions: SocksUdpSessions,
    dns: Arc<Mutex<DnsListeners>>,
    tunnels: Arc<Mutex<TunnelListeners>>,
    named_proxy: Arc<Mutex<named_proxy::ProxyListeners>>,
    global_shadowsocks: Arc<Mutex<named_proxy::GlobalShadowsocks>>,
    global_vmess: Arc<Mutex<named_proxy::GlobalVmess>>,
    global_tuic: Arc<Mutex<named_proxy::GlobalTuic>>,
    tun: Arc<Mutex<tun::TunSlot>>,
    named_tun: Arc<Mutex<tun::NamedTunListeners>>,
    #[cfg(feature = "mitm")]
    mitm: Arc<Mutex<crate::mitm::MitmSlot>>,
    #[cfg(target_os = "linux")]
    firewall: Firewall,
    source: Arc<ConfigSource>,
    home: Arc<PathBuf>,
    cache: Arc<CacheStore>,
    ui_updates: Arc<Mutex<()>>,
    geo_updates: Arc<Mutex<()>>,
    outbound_logs: mpsc::Sender<(LogLevel, String)>,
}

// The daemon serves rules from the compiled tunnel, including after a PATCH.
// Reload parses a fresh source rather than using the live listener settings.
fn discard_compiled_rule_source(config: &mut ValidatedConfig) {
    config.raw.rules = Vec::new();
    config.raw.sub_rules = Default::default();
}

impl Executor {
    pub async fn start(
        mut config: ValidatedConfig,
        source: ConfigSource,
        home: PathBuf,
        cache: Arc<CacheStore>,
        outbound_logs: mpsc::Sender<(LogLevel, String)>,
    ) -> Result<Self, String> {
        #[cfg(target_os = "linux")]
        Firewall::validate(&config.raw).map_err(firewall_error)?;
        discard_compiled_rule_source(&mut config);
        let stats = ConnectionManager::new();
        cache.set_store_selected(config.raw.profile.store_selected);
        let tunnel = Tunnel::from_validated_config_at(&config, Some(cache.clone()), stats, &home)?;
        tunnel.set_outbound_logger(outbound_logs.clone());
        tunnel.initialize_providers().await;
        #[cfg(feature = "mitm")]
        let mitm = {
            let mut slot = crate::mitm::MitmSlot::default();
            slot.configure_tunnel(&home, &config, Some(cache.clone()), &tunnel, false)
                .await?;
            Arc::new(Mutex::new(slot))
        };
        let live = Live::new(config.raw, tunnel)?;
        let (sender, rx) = watch::channel(Arc::new(live));
        let sender = Arc::new(sender);
        Self::bind_dns_service(&sender.borrow().running.tunnel, &sender);
        cache.set_fakeip_ranges(
            sender
                .borrow()
                .running
                .tunnel
                .resolver()
                .persistent_fakeip_ranges(),
        );
        let udp_sessions = SocksUdpSessions::default();
        let service: runtime::Live = {
            let rx = rx.clone();
            Arc::new(move || {
                let live = rx.borrow();
                runtime::Snapshot {
                    tunnel: live.running.tunnel.clone(),
                    access: live.access.clone(),
                }
            })
        };
        let mut dns = DnsListeners::default();
        let mut raw = sender.borrow().running.raw.clone();
        // Only a fresh executor can skip reconciling absent listeners.
        // On reload an empty configuration must retire existing endpoints.
        if raw.dns.enable {
            dns.update(&raw, service.clone()).await;
        }
        let mut named_proxy = named_proxy::ProxyListeners::default();
        if !config.named_proxy.is_empty()
            || !config.named_tunnels.is_empty()
            || !config.named_transparent.is_empty()
        {
            named_proxy
                .update(
                    NamedInbounds {
                        proxies: config.named_proxy,
                        tunnels: config.named_tunnels,
                        redirects: config.named_transparent,
                    },
                    &raw,
                    service.clone(),
                    &home,
                    &udp_sessions,
                    logs(&outbound_logs),
                )
                .await;
        }
        let mut listeners = ListenerTasks::new();
        let pending =
            listeners::ListenerChanges::prepare(&mut listeners, &mut raw, logs(&outbound_logs))
                .await;
        if !Arc::ptr_eq(&raw, &sender.borrow().running.raw) {
            let running = sender.borrow().running.clone();
            if running.raw.effective_routing_mark() != raw.effective_routing_mark() {
                running.tunnel.apply_runtime_settings(&raw);
            }
            sender.send_replace(Arc::new(Live::new(raw.clone(), running.tunnel)?));
        }
        #[cfg(target_os = "linux")]
        let firewall = {
            let firewall = Firewall::default();
            firewall.configure(&raw).await.map_err(firewall_error)?;
            firewall
        };
        let stats = sender.borrow().running.tunnel.stats().clone();
        if raw.traffic_ledger.enable {
            let ledger =
                mahoro_core::cache::ledger::Ledger::start(cache.clone(), &raw.traffic_ledger);
            ledger.set_interface(&raw.interface_name);
            stats.set_ledger(Some(ledger));
        }
        if raw.logbook.enable {
            let book = mahoro_core::cache::logbook::Logbook::start(cache.clone(), &raw.logbook);
            sender.borrow().running.tunnel.attach_logbook(book);
        }
        sender
            .borrow()
            .running
            .tunnel
            .start_watchdog(&raw.memory_watchdog);
        pending.start(&mut listeners, service.clone(), &udp_sessions);
        let mut global_shadowsocks = named_proxy::GlobalShadowsocks::default();
        if !raw.ss_config.is_empty() {
            global_shadowsocks
                .update(&raw.ss_config, service.clone(), &udp_sessions)
                .await;
        }
        let mut global_vmess = named_proxy::GlobalVmess::default();
        if !raw.vmess_config.is_empty() {
            global_vmess
                .update(&raw.vmess_config, service.clone())
                .await;
        }
        let mut global_tuic = named_proxy::GlobalTuic::default();
        if raw.tuic_server.enable {
            global_tuic
                .update(&raw.tuic_server, service.clone(), &home)
                .await;
        }
        let mut named_tun = tun::NamedTunListeners::default();
        if !config.named_tun.is_empty() {
            named_tun
                .update(config.named_tun, rx.clone(), &udp_sessions)
                .await;
        }
        let mut tun = tun::TunSlot::default();
        if raw.tun.enable {
            tun.update(&raw, rx, &udp_sessions).await;
        }
        let mut tunnels = TunnelListeners::default();
        if !config.tunnels.is_empty() {
            tunnels
                .update(config.tunnels, service.clone(), &udp_sessions)
                .await;
        }
        cache.set_store_selected(sender.borrow().running.raw.profile.store_selected);
        let executor = Self {
            live: sender,
            service,
            listeners: Arc::new(Mutex::new(ListenerState {
                tasks: listeners,
                shutting_down: false,
            })),
            udp_sessions,
            dns: Arc::new(Mutex::new(dns)),
            tunnels: Arc::new(Mutex::new(tunnels)),
            named_proxy: Arc::new(Mutex::new(named_proxy)),
            global_shadowsocks: Arc::new(Mutex::new(global_shadowsocks)),
            global_vmess: Arc::new(Mutex::new(global_vmess)),
            global_tuic: Arc::new(Mutex::new(global_tuic)),
            tun: Arc::new(Mutex::new(tun)),
            named_tun: Arc::new(Mutex::new(named_tun)),
            #[cfg(feature = "mitm")]
            mitm,
            #[cfg(target_os = "linux")]
            firewall,
            source: Arc::new(source),
            home: Arc::new(home),
            cache,
            ui_updates: Arc::new(Mutex::new(())),
            geo_updates: Arc::new(Mutex::new(())),
            outbound_logs,
        };
        executor.auto_update_ui().await;
        Ok(executor)
    }

    // Controller writes outlive their HTTP requests. Check for terminal shutdown
    // under the same lock that serializes each complete configuration change.
    async fn lock_config(&self) -> Result<tokio::sync::MutexGuard<'_, ListenerState>, String> {
        let state = self.listeners.lock().await;
        if state.shutting_down {
            return Err("executor is shutting down".to_owned());
        }
        Ok(state)
    }

    async fn apply_change(
        &self,
        listeners: &mut ListenerTasks,
        change: ConfigChange,
    ) -> Result<(), String> {
        let old = self.current();
        match change {
            ConfigChange::Patch(mut patch) => {
                let tun_patch = patch.take_tun_patch().map_err(str::to_owned)?;
                let tuic_patch = patch.take_tuic_server_patch().map_err(str::to_owned)?;
                let configured = self.live.borrow().sniffing_configured;
                if !configured {
                    patch.sniffing = None;
                }
                let mut raw = (*old.raw).clone();
                // Go uses each listener's reported JSON as its fallback PATCH value.
                // Parsing that string as a listener URL closes the listener.
                raw.ss_config.clear();
                raw.vmess_config.clear();
                let tun_patched = tun_patch.is_some();
                if let Some(tun_patch) = tun_patch {
                    tun_patch.apply_to(&mut raw.tun);
                    tun::ensure_supported(&raw.tun, &raw)?;
                }
                patch.apply_to(&mut raw);
                if let Some(tuic_patch) = tuic_patch {
                    tuic_patch.apply_to(&mut raw.tuic_server);
                }
                let mut live = Live::new(raw, old.tunnel.clone())?;
                live.sniffing_configured = configured;
                self.replace_listeners(listeners, live, false, true).await?;
                self.update_global_proxies().await;
                if tun_patched {
                    self.update_tun().await;
                }
                Ok(())
            }
            ConfigChange::Reload {
                path,
                payload,
                force,
            } => {
                let bytes = if !payload.is_empty() {
                    payload.into_bytes()
                } else if path.is_empty() {
                    self.source.read().map_err(|e| e.to_string())?
                } else {
                    read_reload_path(&self.home, Path::new(&path))?
                };
                let mut config = old
                    .tunnel
                    .parse_reload_at(&bytes, &self.home)
                    .map_err(|e| e.to_string())?;
                let raw = &mut config.raw;
                raw.secret.clone_from(&old.raw.secret);
                raw.external_controller
                    .clone_from(&old.raw.external_controller);
                raw.external_controller_cors
                    .clone_from(&old.raw.external_controller_cors);
                if !force {
                    raw.port = old.raw.port;
                    raw.socks_port = old.raw.socks_port;
                    raw.mixed_port = old.raw.mixed_port;
                    raw.redir_port = old.raw.redir_port;
                    raw.tproxy_port = old.raw.tproxy_port;
                    raw.ss_config.clone_from(&old.raw.ss_config);
                    raw.vmess_config.clone_from(&old.raw.vmess_config);
                    raw.tuic_server.clone_from(&old.raw.tuic_server);
                    raw.allow_lan = old.raw.allow_lan;
                    raw.bind_address.clone_from(&old.raw.bind_address);
                    raw.skip_auth_prefixes
                        .clone_from(&old.raw.skip_auth_prefixes);
                    raw.lan_allowed_ips.clone_from(&old.raw.lan_allowed_ips);
                    raw.lan_disallowed_ips
                        .clone_from(&old.raw.lan_disallowed_ips);
                }
                self.reload(listeners, config, &old, force).await?;
                Ok(())
            }
        }
    }

    #[cfg(unix)]
    pub(crate) async fn reload_from_source(
        &self,
        flags: &crate::flags::Flags,
    ) -> Result<Arc<RawConfig>, String> {
        let mut state = self.lock_config().await?;
        let bytes = self.source.read().map_err(|error| error.to_string())?;
        let old = self.current();
        let mut config = old
            .tunnel
            .parse_reload_at(&bytes, &self.home)
            .map_err(|error| error.to_string())?;
        flags.overrides(&mut config.raw);
        crate::check_controller(&config.raw)?;
        let raw = self.reload(&mut state.tasks, config, &old, true).await?;
        drop(bytes);
        drop(old);
        drop(state);
        crate::trim_allocator();
        Ok(raw)
    }

    #[cfg(feature = "mitm-script")]
    async fn update_mitm_module(
        &self,
        name: &str,
        enabled: Option<bool>,
        refresh: bool,
    ) -> Result<mahoro_core::script::ModuleSummary, (u16, String)> {
        let _config = self.lock_config().await.map_err(|error| (503, error))?;
        let current = self.current();
        let mut raw = (*current.raw).clone();
        let Some(entry) = raw.modules.iter_mut().find(|m| m.name == name) else {
            return Err((404, format!("module {name:?} not found")));
        };
        if let Some(en) = enabled {
            entry.enabled = en;
        }
        // On explicit refresh, drop the cached ETag so the remote origin is re-checked cleanly.
        if refresh && let Some(url) = entry.url.as_deref() {
            let _ = self.cache.set_etag_with_hash(
                url,
                &mahoro_core::cache::EtagWithHash {
                    etag: String::new(),
                    hash: [0u8; 32],
                    updated_unix_secs: 0,
                },
            );
        }

        let home = self.home.as_ref().as_path();
        let validated_mitm = mahoro_core::config::validate_mitm(&raw.mitm, Some(home))
            .map_err(|e| (400, e.to_string()))?;
        let validated_http_engine = mahoro_core::config::validate_http_engine(&raw.http_engine)
            .map_err(|e| (400, e.to_string()))?;
        let default_max_body = validated_http_engine.as_ref().map_or(
            mahoro_core::config::DEFAULT_HTTP_ENGINE_MAX_BODY_SIZE,
            |h| h.max_body_size,
        );
        let validated_rules = mahoro_core::config::compile_mitm_rules(
            &raw.rewrite,
            &raw.map_local,
            default_max_body,
            Some(home),
        )
        .map_err(|e| (400, e.to_string()))?;
        let validated_capture = mahoro_core::config::validate_capture(&raw.capture)
            .map_err(|e| (400, e.to_string()))?;
        let validated_scripts = mahoro_core::config::validate_scripts(&raw.scripts, Some(home))
            .map_err(|e| (400, e.to_string()))?;
        let validated_modules = mahoro_core::config::validate_modules(&raw.modules, Some(home))
            .map_err(|e| (400, e.to_string()))?;

        self.mitm
            .lock()
            .await
            .configure_tunnel_parts(
                home,
                &raw,
                validated_mitm.as_ref(),
                validated_http_engine.as_ref(),
                validated_rules.as_ref(),
                validated_capture.as_ref(),
                &validated_scripts,
                &validated_modules,
                Some(self.cache.clone()),
                &current.tunnel,
                true,
            )
            .await
            .map_err(|e| (502, e))?;

        let live = Live::new(raw, current.tunnel.clone()).map_err(|e| (500, e))?;
        self.live.send_replace(Arc::new(live));

        current
            .tunnel
            .module_registry()
            .and_then(|reg| reg.summaries().into_iter().find(|m| m.name == name))
            .ok_or_else(|| (404, format!("module {name:?} not found")))
    }

    async fn reload(
        &self,
        listeners: &mut ListenerTasks,
        mut config: ValidatedConfig,
        old: &RunningConfig,
        reload_global_proxies: bool,
    ) -> Result<Arc<RawConfig>, String> {
        ensure_supported_inbounds(&config)?;
        #[cfg(target_os = "linux")]
        Firewall::validate(&config.raw).map_err(firewall_error)?;
        mahoro_net::interfaces::flush_interface_cache();
        Tunnel::prepare_geodata(&config, &self.home).await?;
        discard_compiled_rule_source(&mut config);
        let forwarding = old.tunnel.suspend_forwarding();
        forwarding.wait().await;
        let tunnel = Tunnel::reload_validated_config_at(
            &config,
            Some(self.cache.clone()),
            &old.tunnel,
            &old.raw,
            &self.home,
        )?;
        tunnel.set_outbound_logger(self.outbound_logs.clone());
        tunnel.inherit_geodata_usage(&old.tunnel);
        tunnel.inherit_udp_dispatcher(&old.tunnel)?;
        tunnel.inherit_forwarding_status(&old.tunnel);
        forwarding.allow_internal();
        tunnel.initialize_providers().await;
        Self::bind_dns_service(&tunnel, &self.live);
        #[cfg(feature = "mitm")]
        self.mitm
            .lock()
            .await
            .configure_tunnel(&self.home, &config, Some(self.cache.clone()), &tunnel, true)
            .await?;
        let live = Live::new(config.raw, tunnel)?;
        // Wait for transactional firewall changes before mutating named
        // listeners. Ordinary reloads apply named listeners first, matching
        // updateListeners, even when no top-level ports will be changed.
        let firewall = cfg!(target_os = "linux")
            && (old.raw.iptables.enable || live.running.raw.iptables.enable);
        let named = NamedInbounds {
            proxies: config.named_proxy,
            tunnels: config.named_tunnels,
            redirects: config.named_transparent,
        };
        let named = if firewall {
            Some(named)
        } else {
            // Retire DNS before handing the same port to a named or global
            // listener. New DNS tasks start once the new resolver is live.
            self.dns
                .lock()
                .await
                .release_changed(&live.running.raw)
                .await;
            self.update_named_proxies(named, &live.running.raw).await;
            None
        };
        self.replace_listeners(listeners, live, true, reload_global_proxies)
            .await?;
        self.dns
            .lock()
            .await
            .update(&self.current().raw, self.service.clone())
            .await;
        if let Some(named) = named {
            self.update_named_proxies(named, &self.current().raw).await;
        }
        if reload_global_proxies {
            self.update_global_proxies().await;
        }
        self.named_tun
            .lock()
            .await
            .update(config.named_tun, self.live.subscribe(), &self.udp_sessions)
            .await;
        // Named listeners are applied before the top-level TUN on every reload.
        self.update_tun().await;
        self.tunnels
            .lock()
            .await
            .update(config.tunnels, self.service.clone(), &self.udp_sessions)
            .await;
        drop(forwarding);
        old.tunnel.stop_provider_updates();
        self.auto_update_ui().await;
        Ok(self.current().raw)
    }

    fn bind_dns_service(tunnel: &Tunnel, live: &Arc<watch::Sender<Arc<Live>>>) {
        // The published configuration already owns the tunnel.
        let live = Arc::downgrade(live);
        tunnel.set_dns_service(move || {
            Some(live.upgrade()?.borrow().running.tunnel.resolver().clone())
        });
    }

    async fn update_named_proxies(&self, listeners: NamedInbounds, settings: &Arc<RawConfig>) {
        self.named_proxy
            .lock()
            .await
            .update(
                listeners,
                settings,
                self.service.clone(),
                &self.home,
                &self.udp_sessions,
                logs(&self.outbound_logs),
            )
            .await;
    }

    async fn update_global_proxies(&self) {
        let raw = self.current().raw;
        self.global_shadowsocks
            .lock()
            .await
            .update(&raw.ss_config, self.service.clone(), &self.udp_sessions)
            .await;
        self.global_vmess
            .lock()
            .await
            .update(&raw.vmess_config, self.service.clone())
            .await;
        self.global_tuic
            .lock()
            .await
            .update(&raw.tuic_server, self.service.clone(), &self.home)
            .await;
    }

    async fn update_tun(&self) {
        let raw = self.current().raw;
        self.tun
            .lock()
            .await
            .update(&raw, self.live.subscribe(), &self.udp_sessions)
            .await;
    }

    /// Finish any active write and reject queued writes before releasing system resources.
    pub(crate) async fn shutdown(&self) -> Result<(), String> {
        let mut state = self.listeners.lock().await;
        state.shutting_down = true;
        self.named_tun.lock().await.close().await;
        self.tun.lock().await.close().await;
        #[cfg(target_os = "linux")]
        self.firewall.stop().await.map_err(firewall_error)?;
        Ok(())
    }

    async fn auto_update_ui(&self) {
        if let Err(error) = self.sync_ui(true).await {
            eprintln!("Error downloading UI: {error}");
        }
    }

    async fn sync_ui(&self, automatic: bool) -> Result<(), String> {
        let _update = self.ui_updates.lock().await;
        let current = self.current();
        mahoro_core::ui::update(&current.raw, &current.tunnel, &self.home, automatic).await
    }

    async fn sync_geodata(&self) -> Result<(), String> {
        let _update = self
            .geo_updates
            .try_lock()
            .map_err(|_| "GEO database is updating, skip".to_owned())?;
        let _config = self.lock_config().await?;
        let current = self.current();
        current.tunnel.update_geodata().await
    }

    pub(crate) async fn run_ntp(&self, controller: &Controller) {
        let mut configs = self.live.subscribe();
        let log = |level: LogLevel, message: String| {
            controller.log(level, message);
        };
        loop {
            let current = configs.borrow_and_update().running.clone();
            let reloaded = async {
                while configs.changed().await.is_ok() {
                    if !Arc::ptr_eq(&configs.borrow_and_update().running.tunnel, &current.tunnel) {
                        return true;
                    }
                }
                false
            };
            let active = if let Some(service) = crate::ntp::Service::new(&current, &log) {
                tokio::select! {
                    biased;
                    active = reloaded => active,
                    () = service.run() => false,
                }
            } else {
                reloaded.await
            };
            if !active {
                break;
            }
        }
    }

    pub(crate) async fn run_geo_updater(&self, controller: &Controller) {
        let schedule = |live: &Arc<Live>| {
            let raw = &live.running.raw;
            raw.geo_auto_update.then_some(raw.geo_update_interval)
        };
        let mut configs = self.live.subscribe();
        loop {
            let current = schedule(&configs.borrow_and_update());
            let changed = configs.wait_for(|live| schedule(live) != current);
            match current {
                Some(hours) if hours > 0 && i64::from(hours) <= i64::MAX / 3_600_000_000_000 => {
                    let period = Duration::from_secs(hours as u64 * 3600);
                    tokio::select! {
                        biased;
                        result = changed => if result.is_err() { return; },
                        () = self.run_geo_schedule(controller, period) => return,
                    }
                }
                _ => {
                    if let Some(interval) = current {
                        log_geo_updater_error(
                            controller,
                            format!("[GEO] Invalid update interval: {interval}"),
                        );
                    }
                    if changed.await.is_err() {
                        return;
                    }
                }
            }
        }
    }

    async fn run_geo_schedule(&self, controller: &Controller, period: Duration) {
        let mut ticker = tokio::time::interval_at(Instant::now() + period, period);
        ticker.set_missed_tick_behavior(MissedTickBehavior::Skip);
        let home = self.home.clone();
        let modified = tokio::task::spawn_blocking(move || Tunnel::geodata_modified_at(&home))
            .await
            .map_err(|error| error.to_string())
            .and_then(|result| result.map_err(|error| error.to_string()));
        let stale = match modified {
            Ok(modified) => SystemTime::now()
                .duration_since(modified)
                .is_ok_and(|age| age > period),
            Err(error) => {
                log_geo_updater_error(
                    controller,
                    format!("[GEO] Get GEO database update time error: {error}"),
                );
                false
            }
        };
        // An unavailable origin on startup must not end the schedule. Subsequent
        // attempts use the monotonic cadence, not the file's wall-clock time.
        if !stale {
            ticker.tick().await;
        }
        loop {
            if let Err(error) = self.sync_geodata().await {
                log_geo_updater_error(
                    controller,
                    format!("[GEO] Failed to update GEO database: {error}"),
                );
            }
            ticker.tick().await;
        }
    }

    async fn replace_listeners(
        &self,
        tasks: &mut ListenerTasks,
        mut live: Live,
        rebuild: bool,
        replace_ports: bool,
    ) -> Result<(), String> {
        let initial_routing_mark = live.running.raw.effective_routing_mark();
        let pending = if replace_ports {
            listeners::ListenerChanges::prepare(
                tasks,
                &mut live.running.raw,
                logs(&self.outbound_logs),
            )
            .await
        } else {
            listeners::ListenerChanges::default()
        };
        #[cfg(target_os = "linux")]
        if let Err(error) = self.firewall.configure(&live.running.raw).await {
            let error = firewall_error(error);
            pending
                .rollback(tasks, self.service.clone(), &self.udp_sessions)
                .map_err(|rollback| format!("{error}; {rollback}"))?;
            return Err(error);
        }
        if !rebuild || live.running.raw.effective_routing_mark() != initial_routing_mark {
            live.running
                .tunnel
                .apply_runtime_settings(&live.running.raw);
        }
        if rebuild {
            if let Some(watchdog) = self.live.borrow().running.tunnel.watchdog() {
                watchdog.stop();
            }
            live.running
                .tunnel
                .resolver()
                .inherit_address_mappings(self.live.borrow().running.tunnel.resolver());
        }
        self.cache
            .set_store_selected(live.running.raw.profile.store_selected);
        let stats = live.running.tunnel.stats();
        let raw = &live.running.raw;
        if rebuild {
            match stats.logbook() {
                Some(book) => {
                    book.reload(&raw.logbook);
                    if raw.logbook.enable {
                        live.running.tunnel.attach_logbook(book);
                    } else {
                        stats.set_logbook(None);
                    }
                }
                None if raw.logbook.enable => {
                    live.running.tunnel.attach_logbook(
                        mahoro_core::cache::logbook::Logbook::start_on_reload(
                            self.cache.clone(),
                            &raw.logbook,
                        ),
                    );
                }
                None => {}
            }
            if let Some(ledger) = stats.ledger() {
                if ledger.reconfigure(&raw.traffic_ledger).await.is_err() {
                    crate::log_line("warning", "Traffic ledger flush failed");
                }
                if !raw.traffic_ledger.enable {
                    stats.set_ledger(None);
                }
            } else if raw.traffic_ledger.enable {
                stats.set_ledger(Some(mahoro_core::cache::ledger::Ledger::start(
                    self.cache.clone(),
                    &raw.traffic_ledger,
                )));
            }
        }
        if let Some(ledger) = stats.ledger()
            && (rebuild || self.live.borrow().running.raw.interface_name != raw.interface_name)
        {
            ledger.set_interface(&raw.interface_name);
        }
        if rebuild {
            live.running.tunnel.start_watchdog(&raw.memory_watchdog);
            // Retire the old resolver's persistent handles only at publication.
            self.cache
                .set_fakeip_ranges(live.running.tunnel.resolver().persistent_fakeip_ranges());
        }
        self.live.send_replace(Arc::new(live));
        pending.start(tasks, self.service.clone(), &self.udp_sessions);
        Ok(())
    }
}

#[cfg(target_os = "linux")]
fn firewall_error(error: String) -> String {
    format!("[IPTABLES] setting iptables failed: {error}")
}

fn log_geo_updater_error(controller: &Controller, message: String) {
    controller.log(LogLevel::Error, message);
}

impl ConfigRuntime for Executor {
    fn current(&self) -> RunningConfig {
        self.live.borrow().running.clone()
    }

    fn shadowsocks_listener_config(&self) -> BoxFuture<'_, String> {
        Box::pin(async { self.global_shadowsocks.lock().await.controller_config() })
    }

    fn vmess_listener_config(&self) -> BoxFuture<'_, String> {
        Box::pin(async { self.global_vmess.lock().await.controller_config() })
    }

    fn tuic_listener_config(&self) -> BoxFuture<'_, Option<RawTuicServer>> {
        Box::pin(async { self.global_tuic.lock().await.controller_config() })
    }

    fn tun_device(&self) -> BoxFuture<'_, Option<String>> {
        Box::pin(async { self.tun.lock().await.device() })
    }

    fn tun_listener_config(&self) -> BoxFuture<'_, Option<mahoro_api::RunningTunConfig>> {
        Box::pin(async { self.tun.lock().await.controller_config() })
    }

    fn apply(&self, change: ConfigChange) -> BoxFuture<'_, Result<(), String>> {
        let executor = self.clone();
        Box::pin(async move {
            let apply = async move {
                let mut state = executor.lock_config().await?;
                let reload = matches!(&change, ConfigChange::Reload { .. });
                let result = executor.apply_change(&mut state.tasks, change).await;
                if reload
                    && result.is_err()
                    && let Some(book) = executor.current().tunnel.stats().logbook()
                {
                    book.record(mahoro_core::cache::logbook::Kind::ReloadFailed);
                }
                drop(state);
                if reload && result.is_ok() {
                    crate::trim_allocator();
                }
                result
            };
            #[cfg(windows)]
            let apply = rebind::track(apply);
            tokio::spawn(apply).await.map_err(|e| e.to_string())?
        })
    }

    fn update_ui(&self) -> BoxFuture<'_, Result<(), String>> {
        let executor = self.clone();
        Box::pin(async move {
            tokio::spawn(async move { executor.sync_ui(false).await })
                .await
                .map_err(|error| error.to_string())?
        })
    }

    fn update_geodata(&self) -> BoxFuture<'_, Result<(), String>> {
        let executor = self.clone();
        Box::pin(async move {
            tokio::spawn(async move { executor.sync_geodata().await })
                .await
                .map_err(|error| error.to_string())?
        })
    }

    #[cfg(feature = "mitm-script")]
    fn update_module(
        &self,
        name: String,
        enabled: Option<bool>,
        refresh: bool,
    ) -> BoxFuture<'_, Result<mahoro_core::script::ModuleSummary, (u16, String)>> {
        let executor = self.clone();
        Box::pin(async move {
            tokio::spawn(async move { executor.update_mitm_module(&name, enabled, refresh).await })
                .await
                .map_err(|e| (500, e.to_string()))?
        })
    }

    fn upgrade_core(
        &self,
        executable: PathBuf,
        channel: String,
        force: bool,
    ) -> BoxFuture<'_, Result<(), String>> {
        Box::pin(async move {
            let current = self.current();
            let asset_base = core_asset_base();
            let update = CoreUpdate {
                release_root: option_env!("MAHORO_UPDATE_RELEASE_ROOT")
                    .unwrap_or("https://github.com/VOD-Studio/mahoro/releases/"),
                current_version: mahoro_common::constant::VERSION,
                asset_base: &asset_base,
                channel: &channel,
                force,
            };
            update
                .install(executable, &current.tunnel, &current.raw.global_ua)
                .await
        })
    }
}

fn core_asset_base() -> String {
    update_asset_base(
        crate::platform_os(),
        crate::platform_arch(),
        env!("MAHORO_TARGET"),
        cfg!(feature = "low-memory"),
    )
}

fn update_asset_base(os: &str, arch: &str, target: &str, low_memory: bool) -> String {
    let arch = match arch {
        "amd64" if os != "android" => "amd64-v1",
        "arm64" if os == "android" => "arm64-v8",
        "arm" if target.starts_with("armv7") => "armv7",
        "arm" if target.starts_with("armv5") => "armv5",
        "arm" => "armv6",
        "mipsle" => "mipsle-softfloat",
        "mips" => "mips-softfloat",
        arch => arch,
    };
    // Keep musl and router builds on their installed variant after /upgrade.
    let mut base = format!("mahoro-{os}-{arch}");
    if os == "linux" && target.contains("-musl") {
        base.push_str("-musl");
        if low_memory {
            base.push_str("-low-memory");
        }
    }
    base
}

pub fn ensure_supported_inbounds(config: &ValidatedConfig) -> Result<(), String> {
    let raw = &config.raw;
    // REDIR and TPROXY are opened independently. On platforms without
    // transparent UDP, a valid TCP REDIR listener must remain active.
    tun::ensure_supported(&raw.tun, raw)?;
    for inbound in &config.named_tun {
        tun::ensure_supported(&inbound.tun, raw)?;
    }
    // Global ss-config is interpreted when its listener starts. A bad cipher
    // disables that listener and leaves the other services running.
    if raw.listeners.iter().any(|listener| {
            !matches!(listener.get("type"), Some(DynValue::String(kind)) if matches!(kind.as_str(), "http" | "socks" | "mixed" | "tunnel" | "tun" | "redir" | "tproxy" | "trojan" | "anytls" | "shadowsocks" | "snell" | "mieru" | "sudoku" | "trusttunnel" | "naive" | "vless" | "vmess" | "shadowquic" | "hysteria2" | "hysteria2-realm" | "tuic"))
        })
    {
        return Err("requested inbound type is unavailable".to_owned());
    }
    for proxy in &config.named_proxy {
        if let Some(kcp) = proxy
            .shadowsocks
            .as_ref()
            .and_then(|options| options.kcptun.as_ref())
        {
            kcp.server_options()
                .map_err(|error| format!("Listener {}: {error}", proxy.listener.name))?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use mahoro_core::config::parse_and_validate_at;
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
    use tokio::net::TcpListener;
    use tokio::sync::mpsc;

    #[test]
    fn update_selects_the_installed_release_variant() {
        for (os, arch, target, low_memory, expected) in [
            (
                "linux",
                "amd64",
                "x86_64-unknown-linux-gnu",
                false,
                "linux-amd64-v1",
            ),
            (
                "linux",
                "amd64",
                "x86_64-unknown-linux-musl",
                false,
                "linux-amd64-v1-musl",
            ),
            (
                "linux",
                "arm64",
                "aarch64-unknown-linux-gnu",
                false,
                "linux-arm64",
            ),
            (
                "linux",
                "arm64",
                "aarch64-unknown-linux-musl",
                false,
                "linux-arm64-musl",
            ),
            (
                "linux",
                "arm",
                "armv7-unknown-linux-musleabihf",
                true,
                "linux-armv7-musl-low-memory",
            ),
            (
                "linux",
                "riscv64",
                "riscv64gc-unknown-linux-musl",
                true,
                "linux-riscv64-musl-low-memory",
            ),
            (
                "darwin",
                "amd64",
                "x86_64-apple-darwin",
                false,
                "darwin-amd64-v1",
            ),
            (
                "darwin",
                "arm64",
                "aarch64-apple-darwin",
                false,
                "darwin-arm64",
            ),
            (
                "windows",
                "amd64",
                "x86_64-pc-windows-msvc",
                false,
                "windows-amd64-v1",
            ),
            (
                "windows",
                "arm64",
                "aarch64-pc-windows-msvc",
                false,
                "windows-arm64",
            ),
        ] {
            assert_eq!(
                update_asset_base(os, arch, target, low_memory),
                format!("mahoro-{expected}")
            );
        }
    }

    #[tokio::test]
    async fn terminal_shutdown_rejects_spawned_and_later_config_changes() {
        let home = tempfile::tempdir().unwrap();
        let source = b"tun: {enable: false, device: initial}\n";
        let executor = Executor::start(
            parse_and_validate_at(source, home.path()).unwrap(),
            ConfigSource::Bytes(source.to_vec()),
            home.path().to_owned(),
            Arc::new(CacheStore::open(home.path().join("cache.redb")).unwrap()),
            mpsc::channel(1).0,
        )
        .await
        .unwrap();
        let reload = || ConfigChange::Reload {
            path: String::new(),
            payload: "tun: {enable: false, device: refreshed}\n".to_owned(),
            force: true,
        };
        executor.apply(reload()).await.unwrap();
        let before = executor.current();
        assert_eq!(before.raw.tun.device, "refreshed");

        // On the current-thread runtime the first poll spawns the write, but
        // shutdown takes the lock before that worker can run. Keep TUN disabled
        // even on regression so the test never opens a real device.
        let patch = ConfigChange::Patch(Box::new(mahoro_api::ConfigPatch {
            tun: Some(serde_json::json!({"enable": false, "device": "queued"})),
            ..Default::default()
        }));
        let (queued, shutdown) = tokio::join!(biased; executor.apply(patch), executor.shutdown());
        shutdown.unwrap();
        assert!(queued.is_err());
        assert!(executor.apply(reload()).await.is_err());
        #[cfg(unix)]
        assert!(
            executor
                .reload_from_source(&crate::Flags::default())
                .await
                .is_err()
        );
        assert!(Arc::ptr_eq(&before.raw, &executor.current().raw));
        assert!(Arc::ptr_eq(&before.tunnel, &executor.current().tunnel));
    }

    #[tokio::test]
    async fn fresh_geo_data_refreshes_on_each_scheduled_tick() {
        geo_refresh_after_outage(false).await;
    }

    #[tokio::test]
    async fn stale_geo_data_recovers_after_the_initial_download_fails() {
        geo_refresh_after_outage(true).await;
    }

    async fn geo_refresh_after_outage(stale: bool) {
        let home = tempfile::tempdir().unwrap();
        let database = home.path().join("GeoSite.dat");
        std::fs::write(
            &database,
            b"\x0a\x12\x0a\x02CN\x12\x0c\x08\x03\x12\x08old.test",
        )
        .unwrap();
        std::fs::OpenOptions::new()
            .write(true)
            .open(&database)
            .unwrap()
            .set_modified(if stale {
                SystemTime::UNIX_EPOCH
            } else {
                SystemTime::now() + Duration::from_secs(3600)
            })
            .unwrap();
        let http = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let config = format!(
            "geox-url:\n  geosite: http://{}/list\nrules:\n  - GEOSITE,cn,REJECT\n",
            http.local_addr().unwrap()
        );
        let cache = CacheStore::open(home.path().join("cache.redb")).unwrap();
        let executor = Arc::new(
            Executor::start(
                parse_and_validate_at(config.as_bytes(), home.path()).unwrap(),
                ConfigSource::Bytes(config.into_bytes()),
                home.path().to_owned(),
                Arc::new(cache),
                mpsc::channel(1).0,
            )
            .await
            .unwrap(),
        );
        let controller = Controller::new(executor.clone());
        let (sent, mut requests) = mpsc::unbounded_channel();
        let mut tasks = tokio::task::JoinSet::new();
        tasks.spawn(async move {
            for response in [
                b"HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\n\r\n".as_slice(),
                b"HTTP/1.1 200 OK\r\nContent-Length: 20\r\n\r\n\x0a\x12\x0a\x02CN\x12\x0c\x08\x03\x12\x08new.test",
            ] {
                let (connection, _) = http.accept().await.unwrap();
                let mut connection = BufReader::new(connection);
                let mut line = String::new();
                while connection.read_line(&mut line).await.unwrap() != 0 && line != "\r\n" {
                    line.clear();
                }
                connection.write_all(response).await.unwrap();
                sent.send(Instant::now()).unwrap();
            }
        });
        let period = Duration::from_millis(35);
        let start = Instant::now();
        tasks.spawn(async move { executor.run_geo_schedule(&controller, period).await });
        let (first, second) = tokio::time::timeout(Duration::from_secs(3), async {
            (
                requests.recv().await.unwrap(),
                requests.recv().await.unwrap(),
            )
        })
        .await
        .unwrap();
        if !stale {
            assert!(first.duration_since(start) >= period);
        }
        assert!(second.duration_since(start) >= if stale { period } else { period * 2 });
        tokio::time::timeout(Duration::from_secs(3), async {
            while !std::fs::read(&database).unwrap().ends_with(b"new.test") {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .unwrap();
        tasks.shutdown().await;
    }
}
