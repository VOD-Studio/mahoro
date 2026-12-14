// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! One Mihomo outbound owns one node and one joined network.

use super::*;
use crate::{
    config::{self, Authentication, Config, MULTICAST_REPLICATOR, NETWORK_RELAY},
    config_updates::Updates,
    controller,
    dictionary::Dictionary,
    is_ad_hoc,
};

#[derive(Clone, PartialEq, Eq)]
pub enum Failure {
    NotFound,
    AccessDenied,
    AuthenticationRequired(Box<Authentication>),
}

impl Failure {
    pub fn error(&self, network_id: u64) -> String {
        match self {
            Self::NotFound if is_ad_hoc(network_id) => {
                "unsupported ZeroTier ad-hoc network ID".into()
            }
            Self::NotFound => "ZeroTier network not found or controller unsupported".into(),
            Self::AccessDenied => "ZeroTier network access denied".into(),
            Self::AuthenticationRequired(auth) => match auth.login_url() {
                Ok(_) => "ZeroTier network authentication required".into(),
                Err(e) => format!("ZeroTier network authentication required: {e}"),
            },
        }
    }
}

impl Authentication {
    pub fn login_url(&self) -> Result<&str> {
        if self.version == 1 {
            return Err("ZeroTier SSO v1 OIDC authentication is unsupported".into());
        }
        if self.url.is_empty() {
            return Err("ZeroTier authentication URL is unavailable".into());
        }
        let valid = url::Url::parse(&self.url)
            .is_ok_and(|url| url.has_host() && matches!(url.scheme(), "http" | "https"))
            && self
                .url
                .split_once("://")
                .is_some_and(|(_, host)| !host.starts_with('/'))
            && !self.url.chars().any(char::is_control);
        if !valid {
            return Err("invalid ZeroTier authentication URL".into());
        }
        Ok(&self.url)
    }
    fn required(data: &[u8]) -> Option<Self> {
        if data.len() <= 2 {
            return Some(Self::default());
        }
        let d = Dictionary::parse(Reader::new(data).sized().ok()?).ok()?;
        let mut auth = Self {
            enabled: true,
            version: d.uint("aV", 0),
            ..Self::default()
        };
        match auth.version {
            0 => {
                auth.url = config::string(&d, "aU", 2047);
                if auth.url.is_empty() {
                    return None;
                }
            }
            1 => {
                auth.issuer = config::string(&d, "iU", 2047);
                auth.central = config::string(&d, "aCU", 2047);
                auth.nonce = config::string(&d, "aN", 127);
                auth.state = config::string(&d, "aS", 255);
                auth.client_id = config::string(&d, "aCID", 255);
                auth.provider = config::string(&d, "aSSOp", 63);
                if auth.provider.is_empty() {
                    auth.provider = "default".into();
                }
            }
            _ => return None,
        }
        Some(auth)
    }
}

#[derive(Default)]
pub(super) struct Network {
    pub(super) multicast: super::multicast::Multicast,
    pub(super) frames: super::frames::Frames,
    pub(super) credentials: super::credentials::Credentials,
    pub(super) id: u64,
    pub(super) config: Option<Arc<Config>>,
    pub(super) failure: Option<Failure>,
    updates: Updates,
    last_request: Option<Instant>,
    last_received: Option<Instant>,
    retrying: bool,
}

impl Network {
    pub(super) fn ready(&self) -> Option<&Config> {
        self.config.as_deref().filter(|_| self.failure.is_none())
    }
    pub(super) fn specialist(&self, address: u64) -> bool {
        self.config
            .as_ref()
            .is_some_and(|cfg| cfg.is_specialist(address, NETWORK_RELAY | MULTICAST_REPLICATOR))
    }
}

impl Node {
    pub fn join(&mut self, network_id: u64) -> Result<()> {
        if network_id == 0 || (!is_ad_hoc(network_id) && is_reserved(controller(network_id))) {
            return Err("invalid ZeroTier network ID".into());
        }
        if self.network.id == network_id {
            return Ok(());
        }
        if self.network.id != 0 {
            return Err("ZeroTier node is already joined to another network".into());
        }
        self.network.id = network_id;
        if let Some(config) = self.options.store.config(network_id, self.address()) {
            self.install(config);
        }
        self.request_network()
    }
    pub fn config(&self) -> Option<&Config> {
        self.network.ready()
    }
    pub fn refresh(&mut self) -> Result<()> {
        if self.network.id == 0 {
            return Err("ZeroTier network not found".into());
        }
        self.network.retrying = self.network.failure.is_some();
        self.request_network()
    }
    fn fail(&mut self, failure: Failure) {
        if self.network.retrying || self.network.failure.as_ref() != Some(&failure) {
            self.actions
                .push_back(Event::NetworkFailure(failure.clone()));
        }
        self.network.failure = Some(failure);
        self.network.retrying = false;
    }
    fn install(&mut self, config: Config) {
        self.trace.set_network(
            config.link.network_id,
            config.remote_trace_target,
            config.remote_trace_level,
        );
        let config = Arc::new(config);
        self.network.config = Some(config.clone());
        self.network.credentials.sent.clear();
        self.network.multicast.announcements.clear();
        self.network.failure = None;
        self.network.retrying = false;
        self.actions.push_back(Event::Configured(config));
        self.announce();
    }

    fn request_network(&mut self) -> Result<()> {
        let id = self.network.id;
        if id == 0 {
            return Ok(());
        }
        let target = controller(id);
        if is_ad_hoc(id) {
            self.network.last_request = Some(self.now);
            if let Some(config) = Config::ad_hoc(id, self.address(), self.wall) {
                if let Some(hub) = config.hub() {
                    self.query(hub);
                }
                self.install(config);
                self.network.last_received = Some(self.now);
            } else {
                self.fail(Failure::NotFound);
            }
            return Ok(());
        }
        if target == self.address() {
            self.fail(Failure::NotFound);
            return Ok(());
        }
        if !self.lookup(target) {
            self.query(target);
            return Ok(());
        }
        let payload = config::request(id, self.network.config.as_deref())?;
        let mut packet = Packet::new(
            target,
            self.address(),
            verb::NETWORK_CONFIG_REQUEST,
            &payload,
        )?;
        packet.compress()?;
        let pending = self.request(&packet, None, 0, id);
        self.send(packet, Some(pending))?;
        self.trace_messages(self.trace.network_config_request(id, target));
        self.network.last_request = Some(self.now);
        Ok(())
    }

    pub(super) fn after_whois(&mut self) {
        let target = controller(self.network.id);
        if self.peers.contains_key(&target)
            && (self.network.config.is_none() || self.network.last_request.is_none())
        {
            let _ = self.request_network();
        }
        self.retry_updates();
    }
    pub(super) fn retry_updates(&mut self) {
        self.retry_credentials();
        self.retry_frames(true);
        self.flush_multicast();
        let ids = self.network.updates.ready().collect::<Vec<_>>();
        for update in ids {
            let _ = self.apply_update(update);
        }
    }
    fn apply_update(&mut self, update: u64) -> Result<()> {
        let Some(raw) = self.network.updates.data(update) else {
            return Ok(());
        };
        let cfg = match Config::parse(raw) {
            Ok(cfg) => cfg,
            Err(error) => {
                self.network.updates.finish(update, false);
                return Err(error);
            }
        };
        let network_id = self.network.id;
        if !cfg.for_node(network_id, self.address()) {
            self.network.updates.finish(update, false);
            return Err(INVALID.into());
        }
        if self.network.ready() != Some(&cfg) {
            loop {
                match cfg.verify(|id| self.peer(id)) {
                    Ok(true) => break,
                    Ok(false) => {
                        self.network.updates.finish(update, false);
                        return Err(INVALID.into());
                    }
                    Err(missing) => {
                        if self.lookup(missing) {
                            continue;
                        }
                        self.query(missing);
                        return Err(UNKNOWN.into());
                    }
                }
            }
            if let Some(raw) = self.network.updates.data(update) {
                let _ = self.options.store.save_config(network_id, raw);
            }
            self.install(cfg);
        }
        self.network.updates.finish(update, true);
        self.network.last_received = Some(self.now);
        self.pending.retain(|_, request| {
            request.verb != verb::NETWORK_CONFIG_REQUEST || request.network != network_id
        });
        Ok(())
    }
    pub(super) fn config_chunk(
        &mut self,
        path: PathKey,
        packet: &Packet,
        payload: &[u8],
        pushed: bool,
    ) -> Result<()> {
        let network_id = self.network.id;
        if Reader::new(payload).u64()? != network_id || network_id == 0 {
            return Ok(());
        }
        let authority = controller(network_id);
        self.lookup(authority);
        let issuer = self.peers.get(&authority).map(|p| &p.identity);
        let change = self.network.updates.receive(
            network_id,
            packet.id(),
            packet.source(),
            payload,
            issuer,
            self.now,
        )?;
        if change.propagate {
            self.propagate(packet.source(), verb::NETWORK_CONFIG, payload);
        }
        let Some(update) = change.complete else {
            return Ok(());
        };
        self.apply_update(update)?;
        if pushed {
            let mut payload = reply_header(packet);
            payload[0] = verb::ECHO;
            payload.extend_from_slice(&network_id.to_be_bytes());
            payload.extend_from_slice(&update.to_be_bytes());
            let _ = self.reply(path, packet.source(), verb::OK, &payload);
        }
        Ok(())
    }
    pub(super) fn network_error(
        &mut self,
        source: u64,
        kind: u8,
        code: u8,
        mut input: Reader<'_>,
    ) -> Result<()> {
        if input.remaining() < 8 {
            return Ok(());
        }
        let id = input.u64()?;
        if id != self.network.id || id == 0 {
            return Ok(());
        }
        if code == 8 && self.allows(source) {
            self.network.multicast.forget(source, input);
            return Ok(());
        }
        if code == 6 {
            return self.send_credentials(source, true);
        }
        if source == controller(id) {
            match code {
                7 => self.fail(Failure::AccessDenied),
                3 | 5 if kind == verb::NETWORK_CONFIG_REQUEST => self.fail(Failure::NotFound),
                9 => {
                    if let Some(auth) = Authentication::required(input.rest()) {
                        self.fail(Failure::AuthenticationRequired(Box::new(auth)))
                    }
                }
                _ => {}
            }
        }
        Ok(())
    }
    pub(super) fn maintain_network(&mut self, contact: bool) {
        let now = self.now;
        self.network.updates.expire(now);
        self.clean_credentials();
        self.maintain_frames();
        self.maintain_multicast(contact);
        if !contact || self.network.id == 0 {
            return;
        }
        let waiting = self.network.last_received < self.network.last_request;
        let period = if waiting {
            SECOND * 5
        } else if self.options.low_bandwidth {
            SECOND * 3840
        } else {
            SECOND * 60
        };
        if self.network.ready().is_none() || elapsed(now, self.network.last_request) >= period {
            let _ = self.request_network();
        }
        let Some(config) = self.network.config.clone() else {
            return;
        };
        for target in config.specialists(NETWORK_RELAY | MULTICAST_REPLICATOR) {
            if target == self.address() {
                continue;
            }
            let Some(peer) = self.peers.get_mut(&target) else {
                self.query(target);
                continue;
            };
            let priority = peer
                .bond
                .paths
                .values()
                .map(|p| p.priority)
                .max()
                .unwrap_or(1)
                .max(1);
            let paths: Vec<_> = peer
                .bond
                .paths
                .iter()
                .filter_map(|(&key, state)| {
                    (elapsed(now, state.last_receive) < PATH_EXPIRATION
                        && state.priority >= priority)
                        .then_some((key, state.last_wire_send.or(state.last_send)))
                })
                .collect();
            let interval = if peer.bond.root {
                SECOND * 224
            } else {
                SECOND * 28
            };
            if !paths.is_empty() && elapsed(now, peer.last_hello) <= interval {
                continue;
            }
            let full = elapsed(now, peer.last_hello) >= SECOND * 60;
            if full {
                peer.last_hello = Some(now);
            }
            let mut sent = false;
            for (key, time) in paths {
                if !full && elapsed(now, time) < SECOND * 14 {
                    continue;
                }
                sent |= if full {
                    self.hello(target, key, 1, 0).is_ok()
                } else {
                    self.probe(target, key, 1, 0, false).is_ok()
                };
            }
            if !sent && let Some((_, upstream)) = self.best_root() {
                let _ = self.hello(target, upstream, 1, 0);
            }
        }
    }
}
