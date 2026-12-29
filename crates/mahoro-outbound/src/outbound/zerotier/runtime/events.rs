//! Apply protocol events in order. The controller may revoke a configuration
//! while other datagrams from the same transport are waiting in the queue.

use std::io;
use std::ops::ControlFlow;
use std::sync::{Arc, RwLock, atomic::Ordering};

use mahoro_common::constant::LogLevel::{Debug, Info, Warning};
use mahoro_zerotier::{
    config::Config,
    is_ad_hoc,
    node::{Event, Failure},
};

use super::{Active, Device, Generation, Input, Ready, Retry, Status, Worker};

impl Worker {
    pub(super) fn fail(&mut self, state: &mut Generation, retry: Retry) {
        state.active = None;
        self.status.send_replace(Status::Retry(Arc::new(retry)));
    }

    pub(super) fn apply_failed(&mut self, state: &mut Generation, error: String) {
        if self.last_failure != error {
            self.log(
                Warning,
                format_args!("apply network {:016x}: {error}", self.profile.network_id),
            );
            self.last_failure.clone_from(&error);
        }
        self.fail(state, Retry::Apply(error));
    }

    fn network_failure(&mut self, state: &mut Generation, failure: Failure) {
        let id = self.profile.network_id;
        if let Failure::AuthenticationRequired(auth) = &failure
            && let Ok(url) = auth.login_url()
        {
            if self.last_failure != url {
                self.log(
                    Info,
                    format_args!(
                        "network {id:016x} authentication required; complete login at {url}"
                    ),
                );
                self.last_failure = url.to_owned();
            }
            // The controller can push an accepted configuration after
            // interactive authentication. Existing dials keep waiting.
            self.fail(state, Retry::Login);
            return;
        }
        let error = failure.error(id);
        if self.last_failure != error {
            if matches!(failure, Failure::AccessDenied) {
                self.log(Warning, format_args!("network {id:016x} access denied"));
            } else {
                self.log(Warning, format_args!("network {id:016x}: {error}"));
            }
            self.last_failure.clone_from(&error);
        }
        self.fail(state, Retry::Controller(error));
    }

    pub(super) fn configure(&mut self, state: &mut Generation, config: Config) {
        match self.install(state, config) {
            Ok(stack) => {
                self.last_failure.clear();
                self.status.send_replace(Status::Ready(stack));
            }
            Err(error) => self.apply_failed(state, error.to_string()),
        }
    }

    fn install(&self, state: &mut Generation, mut config: Config) -> io::Result<Arc<Ready>> {
        if config.link.assigned.is_empty() {
            return Err(io::Error::other(
                "ZeroTier controller assigned no managed addresses",
            ));
        }
        config.link.mtu = self.profile.effective_mtu(config.link.mtu);
        if let Some(active) = state.active.as_mut()
            && active.config.link.mtu == config.link.mtu
            && active.config.managed_addresses_equal(&config)
        {
            // A policy, route or DNS update keeps the device and all open
            // streams. The route table still rechecks every packet write.
            let dns = self
                .profile
                .resolver(&config, &active.stack.device, self.ipv6_timeout)?;
            state
                .link
                .apply_network_config(&config.link, &mut state.node)
                .map_err(io::Error::other)?;
            active.stack.device.update(&config)?;
            *active.stack.dns.write().unwrap() = dns;
            active.config = config;
            return Ok(active.stack.clone());
        }
        let (device, output) = Device::open(&config, self.profile.congestion)
            .map_err(|error| io::Error::other(format!("create ZeroTier stack device: {error}")))?;
        let dns = self.profile.resolver(&config, &device, self.ipv6_timeout)?;
        state
            .link
            .apply_network_config(&config.link, &mut state.node)
            .map_err(io::Error::other)?;
        let action = if state.active.is_some() {
            "updated"
        } else {
            "joined"
        };
        let link = &config.link;
        self.log(
            Info,
            format_args!(
                "{action} network {:016x} ({}), addresses=[{}] routes={:?} mtu={}",
                link.network_id,
                config.name,
                link.assigned
                    .iter()
                    .map(ToString::to_string)
                    .collect::<Vec<_>>()
                    .join(" "),
                link.routes,
                link.mtu
            ),
        );
        let stack = Arc::new(Ready {
            device,
            dns: RwLock::new(dns),
        });
        state.active = Some(Active {
            config,
            stack: stack.clone(),
            output,
        });
        Ok(stack)
    }

    pub(super) async fn process_events(
        &mut self,
        state: &mut Generation,
        input: &Input,
    ) -> ControlFlow<()> {
        let network = self.profile.network_id;
        while let Some(event) = state.node.pop_event() {
            match event {
                Event::Send(path, data) => {
                    if let Err(error) = state
                        .wire
                        .send(path.local_socket, path.endpoint, &data)
                        .await
                    {
                        if data.len() > 16 {
                            state.node.failed_send(
                                path,
                                u64::from_be_bytes(data[..8].try_into().unwrap()),
                            );
                        }
                        self.log(Debug, format_args!("wire send: {error}"));
                    }
                }
                Event::Frame(frame) => {
                    if let Some(active) = &state.active {
                        match state.link.handle_frame(frame, &mut state.node) {
                            Ok(Some(data)) => {
                                if let Err(error) = active.stack.device.input(data) {
                                    self.log(Debug, format_args!("deliver IP packet: {error}"));
                                }
                            }
                            Err(error) => self.log(Debug, format_args!("receive frame: {error}")),
                            Ok(None) => {}
                        }
                    }
                }
                Event::Configured(config) => {
                    if state
                        .node
                        .config()
                        .is_none_or(|current| !std::ptr::eq(current, config.as_ref()))
                    {
                        continue;
                    }
                    let update = state.active.is_some();
                    let description = match (is_ad_hoc(network), update) {
                        (true, true) => "ad-hoc configuration refresh accepted",
                        (true, false) => "ad-hoc configuration created",
                        (false, true) => "controller configuration update accepted",
                        (false, false) => "controller configuration accepted",
                    };
                    self.log(
                        if update { Debug } else { Info },
                        format_args!("network {network:016x} {description}"),
                    );
                    self.configure(state, (*config).clone());
                }
                Event::NetworkFailure(failure) => self.network_failure(state, failure),
                Event::Collision => return ControlFlow::Break(()),
                Event::Online(online) => {
                    input.online.store(online, Ordering::Relaxed);
                    let address = state.node.address();
                    if online {
                        self.log(Info, format_args!("node {address:010x} is online"));
                    } else {
                        self.log(Warning, format_args!("node {address:010x} is offline"));
                    }
                }
                Event::PeerLearned { address, root } => {
                    let role = if root { "root" } else { "peer" };
                    self.log(Debug, format_args!("loaded {role} identity {address:010x}"));
                }
                Event::PathLearned { address, path } => {
                    self.log(
                        Debug,
                        format_args!("peer {address:010x} authenticated path {}", path.endpoint),
                    );
                }
                Event::PeerRouteChanged {
                    address,
                    endpoint,
                    path_count,
                } => match endpoint {
                    Some(peer) => self.log(
                        Debug,
                        format_args!("peer {address:010x} selected direct route via {peer}"),
                    ),
                    None if path_count == 0 => self.log(
                        Debug,
                        format_args!("peer {address:010x} selected upstream relay route"),
                    ),
                    None => self.log(
                        Debug,
                        format_args!("peer {address:010x} selected {path_count} direct paths"),
                    ),
                },
                Event::LocalSurfaceChanged {
                    reporter,
                    moon,
                    endpoint,
                    previous_endpoint,
                    path_count,
                } => {
                    let role = if moon { "moon" } else { "planet" };
                    self.log(Debug, format_args!("external surface changed {previous_endpoint} -> {endpoint} after report from {role} root {reporter:010x}; revalidating {path_count} paths"));
                }
                Event::RemoteTrace { .. } => {}
            }
        }
        ControlFlow::Continue(())
    }
}
