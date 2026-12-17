// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

use std::io;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use tokio::time::timeout;

use super::{Inner, State, closed, now};
use crate::tcpfallback::{Session, direct_evidence, eligible};
use crate::{ANY_LOCAL_SOCKET, LogLevel, TcpFallbackMode, lock};

pub(super) fn unavailable() -> io::Error {
    io::Error::new(
        io::ErrorKind::NotConnected,
        "ZeroTier TCP fallback is not connected",
    )
}

impl State {
    fn needs_relay(&self) -> bool {
        self.active().is_ok() && self.relay.is_none() && self.policy.relay_required(now())
    }
}

impl Inner {
    /// None means this packet did not enter the relay path.
    pub(super) fn send_relay(
        self: &Arc<Self>,
        remote: SocketAddr,
        packet: &[u8],
    ) -> Option<io::Result<()>> {
        if self.config.tcp_fallback_mode == TcpFallbackMode::Disabled
            || !eligible(remote, packet.len())
        {
            return None;
        }
        let mut state = lock(&self.state);
        if let Err(error) = state.active() {
            return Some(Err(error));
        }
        let decision = state.policy.observe_send(now());
        if decision.connect && state.relay.is_none() && !state.relay_opening {
            state.relay_opening = true;
            self.workers.spawn(self.clone().open_relay());
        }
        if !decision.relay {
            return None;
        }
        let relay = state.relay.clone()?;
        drop(state);
        Some(relay.send(remote, packet))
    }

    async fn open_relay(self: Arc<Self>) {
        let address = self.config.relay();
        let result = self
            .cancellable(async {
                let connection =
                    timeout(Duration::from_secs(15), self.dialer.dial_tcp(address)).await??;
                Session::new(connection).await
            })
            .await;
        let candidate = lock(&self.state).needs_relay();
        if candidate && result.is_ok() {
            self.log(
                LogLevel::Info,
                format_args!("TCP fallback relay connection established to {address}"),
            );
        }
        let mut state = lock(&self.state);
        state.relay_opening = false;
        // The log callback is external code and can race direct recovery.
        match result {
            Ok(session) if candidate && state.needs_relay() => {
                let relay = Arc::new(session);
                state.relay = Some(relay.clone());
                self.workers.spawn(self.clone().run_relay(relay));
            }
            Ok(session) => {
                drop(state);
                let _ = session.close();
            }
            Err(err) if state.active().is_ok() => {
                drop(state);
                self.log(
                    LogLevel::Debug,
                    format_args!("TCP fallback connection failed: {err}"),
                );
            }
            Err(_) => {}
        }
    }

    async fn run_relay(self: Arc<Self>, relay: Arc<Session>) {
        let result = relay
            .run(|remote, packet| {
                let this = &self;
                let current = &relay;
                async move {
                    let node = {
                        let state = lock(&this.state);
                        if !state
                            .relay
                            .as_ref()
                            .is_some_and(|s| Arc::ptr_eq(s, current))
                        {
                            return Err(closed());
                        }
                        state.active()?.clone()
                    };
                    this.process(node.as_ref(), ANY_LOCAL_SOCKET, remote, &packet, now())
                        .await;
                    Ok(())
                }
            })
            .await;
        let active = {
            let mut state = lock(&self.state);
            if state.relay.as_ref().is_some_and(|s| Arc::ptr_eq(s, &relay)) {
                state.relay = None;
                state.active().is_ok()
            } else {
                false
            }
        };
        let _ = relay.close();
        if active && let Err(err) = result {
            self.log(LogLevel::Debug, format_args!("TCP fallback closed: {err}"));
        }
    }

    pub(super) fn note_direct(&self, remote: SocketAddr, len: usize, received: Instant) {
        if !direct_evidence(remote, len) {
            return;
        }
        let mut state = lock(&self.state);
        if state.active().is_err() {
            return;
        }
        state.policy.observe_direct(received);
        if self.config.tcp_fallback_mode != TcpFallbackMode::Force
            && let Some(relay) = state.relay.take()
        {
            drop(state);
            let _ = relay.close();
            self.log(
                LogLevel::Info,
                format_args!("direct UDP recovered; TCP fallback closed"),
            );
        }
    }
}
