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
            let tcp = host
                .as_ref()
                .ok()
                .copied()
                .zip(port)
                .map(|(mut address, port)| {
                    address.set_port(port);
                    ListenerKey {
                        address,
                        transport: ListenerTransport::Tcp,
                        mode: kind.socket_mode(),
                    }
                });

            // A partial rollback can leave just one transport. Retry missing
            // required sockets even when the requested address hasn't changed.
            if let Some(tcp) = tcp {
                let udp = ListenerKey {
                    transport: ListenerTransport::Udp,
                    ..tcp
                };
                let active = |key| {
                    tasks
                        .get(&key)
                        .is_some_and(|task| task.kind == kind && !task.task.is_finished())
                };
                if active(tcp) && (!kind.serves_udp() || udp.optional_udp() || active(udp)) {
                    continue;
                }
            }
            // Keep later services in place during each bind. For example,
            // HTTP cannot take the old Mixed port until the next reload.
            for (key, task) in tasks.extract_if(.., |_, task| task.kind == kind) {
                #[cfg(windows)]
                if key.transport == ListenerTransport::Tcp && !task.task.is_finished() {
                    super::rebind::released(key.address);
                }
                task.task.abort();
                let _ = task.task.await;
                changes.stopped.push((key, task.kind, task.options));
            }
            let Some(tcp) = tcp else {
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
            let address = tcp.address;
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
        use std::fmt::Write;

        drop(self.pending);
        let mut failures = String::new();
        for (key, kind, options) in self.stopped {
            let listener = match BoundListener::bind(key, 0, options) {
                Ok(listener) => listener,
                Err(error) => {
                    if !failures.is_empty() {
                        failures.push_str("; ");
                    }
                    let _ = write!(failures, "restore {key}: {error}");
                    continue;
                }
            };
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
        if failures.is_empty() {
            Ok(())
        } else {
            Err(failures)
        }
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

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn rollback_reports_all_conflicts_and_restores_other_listeners() {
        use super::super::{Access, Snapshot};
        use mahoro_core::tunnel::Tunnel;
        use tokio::net::TcpListener;

        async fn bind() -> (ListenerKey, TcpListener) {
            let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
            let key = ListenerKey {
                address: listener.local_addr().unwrap(),
                transport: ListenerTransport::Tcp,
                mode: Inbound::Http.socket_mode(),
            };
            (key, listener)
        }

        // Another process took HTTP and SOCKS UDP. The candidate listener
        // must release the old SOCKS TCP port before restoration.
        let (http, _busy_http) = bind().await;
        let (socks, candidate, busy_udp) = loop {
            let (key, listener) = bind().await;
            match std::net::UdpSocket::bind(key.address) {
                Ok(udp) => break (key, listener, udp),
                Err(err) if err.kind() == io::ErrorKind::AddrInUse => continue,
                Err(err) => panic!("{err}"),
            }
        };
        let udp = ListenerKey {
            transport: ListenerTransport::Udp,
            ..socks
        };
        let mut raw = Arc::new(RawConfig {
            socks_port: socks.address.port() as isize,
            ..RawConfig::default()
        });
        let access = Arc::new(Access::new(&raw).unwrap());
        let tunnel = Tunnel::from_raw_config(&raw, None).unwrap();
        let live: Live = Arc::new(move || Snapshot {
            access: access.clone(),
            tunnel: tunnel.clone(),
        });
        let options = raw.tcp_listen_options();
        let changes = ListenerChanges {
            pending: vec![(socks, Inbound::Mixed, BoundListener::Tcp(candidate))],
            stopped: vec![
                (http, Inbound::Http, options),
                (socks, Inbound::Socks, options),
                (udp, Inbound::Socks, options),
            ],
        };
        let mut tasks = ListenerTasks::new();
        let sessions = SocksUdpSessions::default();
        let error = changes
            .rollback(&mut tasks, live.clone(), &sessions)
            .unwrap_err();
        for key in [http, udp] {
            assert!(error.contains(&format!("restore {key}:")), "{error}");
        }
        assert!(tasks[&socks].kind == Inbound::Socks);
        assert_eq!(
            std::net::TcpListener::bind(socks.address)
                .unwrap_err()
                .kind(),
            io::ErrorKind::AddrInUse
        );

        // A subsequent unchanged reload must repair the missing transport.
        drop(busy_udp);
        let (logs, _messages) = mpsc::channel(1);
        let changes = ListenerChanges::prepare(
            &mut tasks,
            &mut raw,
            super::super::Logs {
                sender: &logs,
                fallback: |_, message| panic!("{message}"),
            },
        )
        .await;
        changes.start(&mut tasks, live, &sessions);
        assert_eq!(
            std::net::UdpSocket::bind(socks.address).unwrap_err().kind(),
            io::ErrorKind::AddrInUse
        );
        for listener in tasks.into_values() {
            listener.task.abort();
            let _ = listener.task.await;
        }
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn tcp_accept_fatal_error_reaches_managed_close() -> io::Result<()> {
        use super::super::{Access, Snapshot, listener_task};
        use crate::listener::ListenerHandle;
        use mahoro_core::tunnel::Tunnel;
        use std::net::Shutdown;
        use std::time::Duration;
        use tokio::net::TcpListener;

        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
        let address = listener.local_addr()?;
        // Linux wakes accept with EINVAL when a listening socket is shut down.
        socket2::SockRef::from(&listener).shutdown(Shutdown::Both)?;
        let raw = RawConfig::default();
        let access = Arc::new(Access::new(&raw).unwrap());
        let tunnel = Tunnel::from_raw_config(&raw, None).unwrap();
        let live: Live = Arc::new(move || Snapshot {
            access: access.clone(),
            tunnel: tunnel.clone(),
        });
        let (done, stopped) = tokio::sync::oneshot::channel();
        let owner = ListenerHandle::start(async move {
            listener_task(listener, address, Inbound::Http, live).await?;
            done.send(()).unwrap();
            Ok(())
        });
        tokio::time::timeout(Duration::from_secs(2), stopped)
            .await?
            .unwrap();
        assert_eq!(
            owner.close().await.unwrap_err().kind(),
            io::ErrorKind::InvalidInput
        );
        let _rebound = TcpListener::bind(address).await?;
        Ok(())
    }

    #[tokio::test]
    async fn tcp_accept_dns_reload_repairs_only_the_failed_transport() -> io::Result<()> {
        use super::super::{Access, DnsListeners, Snapshot};
        use mahoro_core::tunnel::Tunnel;
        use tokio::net::{TcpListener, TcpStream};

        let mut raw = RawConfig::default();
        let access = Arc::new(Access::new(&raw).unwrap());
        let tunnel = Tunnel::from_raw_config(&raw, None).unwrap();
        let live: Live = Arc::new(move || Snapshot {
            access: access.clone(),
            tunnel: tunnel.clone(),
        });
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
        let address = listener.local_addr()?;
        raw.dns.enable = true;
        raw.dns.listen = address.to_string();
        let mut dns = DnsListeners::default();
        drop(listener);
        dns.update(&raw, live.clone()).await;
        let udp = dns.udp.as_ref().unwrap().id();
        let tcp = dns.tcp.as_mut().unwrap();
        tcp.abort();
        assert!(tcp.await.unwrap_err().is_cancelled());

        dns.update(&raw, live).await;
        let _client = TcpStream::connect(address).await?;
        assert_eq!(dns.udp.as_ref().unwrap().id(), udp);
        raw.dns.enable = false;
        dns.release_changed(&raw).await;
        let _rebound = TcpListener::bind(address).await?;
        Ok(())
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
