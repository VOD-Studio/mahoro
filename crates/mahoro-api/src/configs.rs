use std::collections::BTreeMap;

use axum::Json;
use axum::body::Bytes;
use axum::extract::{Query, State};
use axum::http::StatusCode;
use mahoro_common::constant::{FindProcessMode, LogLevel, TunnelMode};
use mahoro_core::config::{RawConfig, RawTuicServer, TunPatch, tun_inet4_address};
use serde::Deserialize;
use serde_json::{Value, json};

use crate::{ApiError, Controller, decode};

pub enum ConfigChange {
    Patch(Box<ConfigPatch>),
    Reload {
        path: String,
        payload: String,
        force: bool,
    },
}

#[derive(Deserialize, Default)]
#[serde(default, rename_all = "kebab-case")]
pub struct TuicServerPatch {
    pub enable: bool,
    pub listen: Option<String>,
    pub token: Option<Vec<String>>,
    pub users: Option<BTreeMap<String, String>>,
    pub certificate: Option<String>,
    pub private_key: Option<String>,
    pub congestion_controller: Option<String>,
    pub max_idle_time: Option<i32>,
    pub authentication_timeout: Option<i32>,
    pub alpn: Option<Vec<String>>,
    pub max_udp_relay_packet_size: Option<i32>,
    pub cwnd: Option<i32>,
    pub bbr_profile: Option<String>,
}

impl TuicServerPatch {
    pub fn apply_to(self, target: &mut RawTuicServer) {
        target.enable = self.enable;
        macro_rules! apply {
            ($($field:ident),+ $(,)?) => {
                $(if let Some(value) = self.$field { target.$field = value; })+
            };
        }
        apply!(
            listen,
            token,
            users,
            certificate,
            private_key,
            congestion_controller,
            max_idle_time,
            authentication_timeout,
            alpn,
            max_udp_relay_packet_size,
            cwnd,
            bbr_profile
        );
    }
}

#[derive(Deserialize, Default)]
#[serde(default, rename_all = "kebab-case")]
pub struct ConfigPatch {
    pub port: Option<isize>,
    pub socks_port: Option<isize>,
    pub mixed_port: Option<isize>,
    pub redir_port: Option<isize>,
    pub tproxy_port: Option<isize>,
    pub allow_lan: Option<bool>,
    pub bind_address: Option<String>,
    pub skip_auth_prefixes: Option<Vec<String>>,
    pub lan_allowed_ips: Option<Vec<String>>,
    pub lan_disallowed_ips: Option<Vec<String>>,
    pub mode: Option<TunnelMode>,
    pub log_level: Option<LogLevel>,
    pub ipv6: Option<bool>,
    pub sniffing: Option<bool>,
    pub tcp_concurrent: Option<bool>,
    pub find_process_mode: Option<FindProcessMode>,
    pub interface_name: Option<String>,
    pub ss_config: Option<String>,
    pub vmess_config: Option<String>,
    pub tun: Option<Value>,
    pub tuic_server: Option<Value>,
}

impl ConfigPatch {
    pub fn take_tun_patch(&mut self) -> Result<Option<TunPatch>, &'static str> {
        match self.tun.take() {
            None | Some(Value::Null) => Ok(None),
            Some(value) => TunPatch::from_json(value)
                .map(Some)
                .map_err(|_| "Body invalid"),
        }
    }

    pub fn take_tuic_server_patch(&mut self) -> Result<Option<TuicServerPatch>, &'static str> {
        match self.tuic_server.take() {
            None | Some(Value::Null) => Ok(None),
            Some(value) if value.is_object() => serde_json::from_value(value)
                .map(Some)
                .map_err(|_| "Body invalid"),
            Some(_) => Err("Body invalid"),
        }
    }

    pub fn apply_to(self, config: &mut RawConfig) {
        macro_rules! apply {
            ($($field:ident),+ $(,)?) => {
                $(if let Some(value) = self.$field { config.$field = value; })+
            };
        }
        apply!(
            port,
            socks_port,
            mixed_port,
            redir_port,
            tproxy_port,
            allow_lan,
            bind_address,
            skip_auth_prefixes,
            lan_allowed_ips,
            lan_disallowed_ips,
            mode,
            log_level,
            ipv6,
            tcp_concurrent,
            find_process_mode,
            interface_name,
            ss_config,
            vmess_config
        );
        if let Some(sniffing) = self.sniffing {
            config.sniffer.enable = sniffing;
        }
    }
}

fn nullable<T: serde::Serialize>(items: &[T]) -> Option<&[T]> {
    (!items.is_empty()).then_some(items)
}

pub async fn get(State(state): State<Controller>) -> Json<Value> {
    let (cfg, ports) = state.runtime.listener_snapshot();
    let ss_config = state.runtime.shadowsocks_listener_config().await;
    let vmess_config = state.runtime.vmess_listener_config().await;
    let tuic_server = state
        .runtime
        .tuic_listener_config()
        .await
        .map_or_else(RawTuicServer::disabled_controller_json, |config| {
            config.controller_json()
        });
    let mut users: Vec<_> = cfg
        .authentication
        .iter()
        .filter_map(|entry| entry.split_once(':').map(|(user, _)| user))
        .collect();
    users.sort_unstable();
    users.dedup();
    let tun_config = state.runtime.tun_listener_config().await.map_or_else(
        || {
            cfg.tun
                .controller_json(&tun_inet4_address(&cfg.dns.fake_ip_range), None)
        },
        |active| active.controller_json(),
    );
    Json(json!({
        "port": ports.http, "socks-port": ports.socks, "mixed-port": ports.mixed,
        "redir-port": ports.redir, "tproxy-port": ports.tproxy,
        "tun": tun_config,
        "tuic-server": tuic_server,
        "ss-config": ss_config, "vmess-config": vmess_config,
        "authentication": nullable(&users), "skip-auth-prefixes": nullable(&cfg.skip_auth_prefixes),
        "lan-allowed-ips": nullable(&cfg.lan_allowed_ips), "lan-disallowed-ips": nullable(&cfg.lan_disallowed_ips),
        "allow-lan": cfg.allow_lan, "bind-address": cfg.bind_address,
        "inbound-tfo": cfg.inbound_tfo, "inbound-mptcp": cfg.inbound_mptcp,
        "mode": cfg.mode, "unified-delay": cfg.unified_delay, "log-level": cfg.log_level,
        "ipv6": cfg.ipv6, "interface-name": cfg.interface_name, "routing-mark": cfg.effective_routing_mark(),
        "geox-url": {"geo-ip": cfg.geox_url.geoip, "geo-site": cfg.geox_url.geosite,
            "mmdb": cfg.geox_url.mmdb, "asn": cfg.geox_url.asn},
        "geo-auto-update": cfg.geo_auto_update, "geo-update-interval": cfg.geo_update_interval,
        "geodata-mode": cfg.geodata_mode, "geodata-loader": cfg.geodata_loader,
        "geosite-matcher": cfg.geosite_matcher, "tcp-concurrent": cfg.tcp_concurrent,
        "find-process-mode": cfg.find_process_mode, "sniffing": cfg.sniffer.enable,
        "global-ua": cfg.global_ua, "etag-support": cfg.etag_support,
        "keep-alive-idle": cfg.keep_alive_idle, "keep-alive-interval": cfg.keep_alive_interval,
        "disable-keep-alive": cfg.disable_keep_alive,
    }))
}

pub async fn patch(State(state): State<Controller>, body: Bytes) -> Result<StatusCode, ApiError> {
    let patch: Option<ConfigPatch> = decode(&body)?;
    apply(
        state,
        ConfigChange::Patch(Box::new(patch.unwrap_or_default())),
    )
    .await
}

#[derive(Deserialize, Default)]
#[serde(default)]
pub struct ReloadRequest {
    path: Option<String>,
    payload: Option<String>,
}

pub async fn put(
    State(state): State<Controller>,
    Query(query): Query<Vec<(String, String)>>,
    body: Bytes,
) -> Result<StatusCode, ApiError> {
    let req: Option<ReloadRequest> = decode(&body)?;
    let req = req.unwrap_or_default();
    let force = query
        .iter()
        .find(|(k, _)| k == "force")
        .is_some_and(|(_, v)| v == "true");
    apply(
        state,
        ConfigChange::Reload {
            path: req.path.unwrap_or_default(),
            payload: req.payload.unwrap_or_default(),
            force,
        },
    )
    .await
}

async fn apply(state: Controller, change: ConfigChange) -> Result<StatusCode, ApiError> {
    state
        .runtime
        .apply(change)
        .await
        .map_err(|error| ApiError::new(StatusCode::BAD_REQUEST, error))?;
    let level = state.runtime.current().raw.log_level;
    if matches!(level, LogLevel::Debug | LogLevel::Info) {
        state.log_formatted(
            LogLevel::Info,
            "Configuration updated",
            "Configuration updated".into(),
        );
    }
    Ok(StatusCode::NO_CONTENT)
}
