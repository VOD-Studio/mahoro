//! Top-level listeners are recreated in service order. A failed bind affects
//! that service alone. The previous sockets are still restorable if applying
//! the system firewall fails and the whole new configuration is rejected.
use super::{
    BoundListener, Inbound, ListenerKey, ListenerTask, ListenerTasks, ListenerTransport, Live,
    LogLevel, RawConfig, SocksUdpSessions, TcpListenOptions, resolve_listener_endpoint,
};
use std::io;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;

impl Inbound {
    pub(super) const ORDER: [Self; 5] = [
        Self::Http,
        Self::Socks,
        Self::Redir,
        Self::TProxy,
        Self::Mixed,
    ];

    fn label(self) -> &'static str {
        match self {
            Self::Http => "HTTP",
            Self::Socks => "SOCKS",
            Self::Redir => "Redir",
            Self::TProxy => "TProxy",
            Self::Mixed => "Mixed(http+socks)",
        }
    }

    pub(super) fn port(self, raw: &RawConfig) -> isize {
        match self {
            Self::Http => raw.port,
            Self::Socks => raw.socks_port,
            Self::Redir => raw.redir_port,
            Self::TProxy => raw.tproxy_port,
            Self::Mixed => raw.mixed_port,
        }
    }

    fn clear(self, raw: &mut Arc<RawConfig>) {
        let raw = Arc::make_mut(raw);
        match self {
            Self::Http => raw.port = 0,
            Self::Socks => raw.socks_port = 0,
            Self::Redir => raw.redir_port = 0,
            Self::TProxy => raw.tproxy_port = 0,
            Self::Mixed => raw.mixed_port = 0,
        }
    }

    fn log_error(self, logs: super::Logs<'_>, message: impl std::fmt::Display) {
        let message = format!("Start {} server error: {message}", self.label());
        if let Err(error) = logs.sender.try_send((LogLevel::Error, message)) {
            (logs.fallback)("error", &error.into_inner().1);
        }
    }
}

pub(super) async fn bind_host(raw: &RawConfig) -> io::Result<SocketAddr> {
    if !raw.allow_lan {
        return Ok((Ipv4Addr::LOCALHOST, 0).into());
    }
    if matches!(raw.bind_address.as_str(), "" | "*") {
        return Ok((Ipv6Addr::UNSPECIFIED, 0).into());
    }
    // genAddr concatenates the literal host and port before preResolve.
    // Only an IP literal or the exact host "localhost" is accepted.
    let endpoint = format!("{}:0", raw.bind_address);
    Ok(resolve_listener_endpoint(&endpoint, ListenerTransport::Tcp)
        .await?
        .address)
}

#[derive(Default)]
pub struct ListenerChanges {
    pending: Vec<(ListenerKey, Inbound, BoundListener)>,
    stopped: Vec<(ListenerKey, Inbound, TcpListenOptions)>,
}

impl ListenerChanges {
    pub async fn prepare(
        tasks: &mut ListenerTasks,
        raw: &mut Arc<RawConfig>,
        logs: super::Logs<'_>,
    ) -> Self {
        let mut changes = Self::default();
        let options = raw.tcp_listen_options();
        let host = if Inbound::ORDER.iter().any(|kind| kind.port(raw) != 0) {
            bind_host(raw).await
        } else {
            Ok((Ipv4Addr::LOCALHOST, 0).into())
        };
        for kind in Inbound::ORDER {
            let requested = kind.port(raw);
            let port = u16::try_from(requested).ok().filter(|&port| port != 0);
            let address = host
                .as_ref()
                .ok()
                .copied()
                .zip(port)
                .map(|(mut addr, port)| {
                    addr.set_port(port);
                    addr
                });

            // Keep later services in place during each bind. For example,
            // HTTP cannot take the old Mixed port until the next reload.
            if tasks
                .iter()
                .any(|(key, task)| task.kind == kind && Some(key.address) == address)
            {
                continue;
            }
            for (key, task) in tasks.extract_if(.., |_, task| task.kind == kind) {
                #[cfg(windows)]
                if key.transport == ListenerTransport::Tcp && !task.task.is_finished() {
                    super::rebind::released(key.address);
                }
                task.task.abort();
                let _ = task.task.await;
                changes.stopped.push((key, task.kind, task.options));
            }
            let Some(address) = address else {
                if requested != 0 {
                    if let Err(error) = &host {
                        kind.log_error(logs, format_args!("listen tcp: {error}"));
                    } else {
                        kind.log_error(
                            logs,
                            format_args!("listen tcp: address {requested}: invalid port"),
                        );
                    }
                    kind.clear(raw);
                }
                continue;
            };
            let tcp = ListenerKey {
                address,
                transport: ListenerTransport::Tcp,
                mode: kind.socket_mode(),
            };
            let listener = match BoundListener::open(tcp, 0, options).await {
                Ok(listener) => listener,
                Err(error) => {
                    kind.log_error(logs, format_args!("listen tcp {address}: {error}"));
                    kind.clear(raw);
                    continue;
                }
            };
            if kind.serves_udp() {
                let udp = ListenerKey {
                    transport: ListenerTransport::Udp,
                    ..tcp
                };
                match BoundListener::bind(udp, 0, options) {
                    Ok(socket) => changes.pending.push((udp, kind, socket)),
                    Err(error) => {
                        kind.log_error(logs, format_args!("listen udp {address}: {error}"));
                        if !udp.optional_udp() {
                            // ReCreateMixed closes TCP but retains its reported
                            // address. SOCKS publishes only after both succeed.
                            if kind == Inbound::Socks {
                                kind.clear(raw);
                            }
                            continue;
                        }
                    }
                }
            }
            changes.pending.push((tcp, kind, listener));
        }
        changes
    }

    pub fn start(self, tasks: &mut ListenerTasks, live: Live, udp_sessions: &SocksUdpSessions) {
        let options = live().access.options;
        for (key, kind, listener) in self.pending {
            let task = listener.spawn(key, kind, live.clone(), udp_sessions);
            tasks.insert(
                key,
                ListenerTask {
                    task,
                    kind,
                    options,
                },
            );
        }
    }

    #[cfg(target_os = "linux")]
    pub fn rollback(
        self,
        tasks: &mut ListenerTasks,
        live: Live,
        udp_sessions: &SocksUdpSessions,
    ) -> Result<(), String> {
        drop(self.pending);
        for (key, kind, options) in self.stopped {
            let listener = BoundListener::bind(key, 0, options)
                .map_err(|error| format!("restore {key}: {error}"))?;
            let task = listener.spawn(key, kind, live.clone(), udp_sessions);
            tasks.insert(
                key,
                ListenerTask {
                    task,
                    kind,
                    options,
                },
            );
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::sync::mpsc;

    #[tokio::test]
    async fn bind_address_requires_brackets_for_ipv6_only_when_lan_is_enabled() {
        let mut raw = RawConfig {
            allow_lan: false,
            bind_address: "::1".to_owned(),
            ..RawConfig::default()
        };
        assert_eq!(bind_host(&raw).await.unwrap().ip(), Ipv4Addr::LOCALHOST);
        raw.allow_lan = true;
        assert!(bind_host(&raw).await.is_err());
        raw.bind_address = "[::1]".to_owned();
        assert_eq!(bind_host(&raw).await.unwrap().ip(), Ipv6Addr::LOCALHOST);
    }

    #[tokio::test]
    async fn bind_address_accepts_only_the_exact_localhost_spelling() {
        let mut raw = RawConfig {
            allow_lan: true,
            ..RawConfig::default()
        };
        for host in ["localhost", "[localhost]", "[127.0.0.1]"] {
            raw.bind_address = host.to_owned();
            assert_eq!(bind_host(&raw).await.unwrap().ip(), Ipv4Addr::LOCALHOST);
        }
        for host in ["LOCALHOST", "localhost.", "127.1", "127.0.0.01"] {
            raw.bind_address = host.to_owned();
            assert!(bind_host(&raw).await.is_err(), "{host}");
        }
    }

    #[tokio::test]
    async fn occupied_ports_report_each_failure_in_service_order() {
        let busy = std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let port = busy.local_addr().unwrap().port() as isize;
        let raw = Arc::new(RawConfig {
            port,
            socks_port: port,
            redir_port: port,
            tproxy_port: port,
            mixed_port: port,
            ..RawConfig::default()
        });
        let (logs, mut messages) = mpsc::channel(5);
        let mut current = raw.clone();
        let mut tasks = ListenerTasks::new();
        let changes = ListenerChanges::prepare(
            &mut tasks,
            &mut current,
            super::super::Logs {
                sender: &logs,
                fallback: |_, _| panic!("unexpected log overflow"),
            },
        )
        .await;
        assert!(changes.pending.is_empty());
        for kind in Inbound::ORDER {
            let (_, text) = messages.try_recv().unwrap();
            assert!(text.starts_with(&format!("Start {} server error:", kind.label())));
            assert_eq!(kind.port(&current), 0);
            assert_eq!(kind.port(&raw), port);
        }
    }
}
