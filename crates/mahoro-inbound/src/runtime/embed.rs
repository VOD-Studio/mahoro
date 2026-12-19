//! 独立于 TUN 和控制面的业务监听器。
use std::collections::HashSet;
use std::io;
use std::path::Path;
use std::sync::Arc;

use mahoro_core::config::RawConfig;
use mahoro_dns::server;
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;

use super::named_proxy::Protocols;
use super::named_proxy::forwarding::{named_transparent_bindings, named_tunnel_bindings};
use super::{
    Access, BoundListener, Inbound, ListenerKey, ListenerTransport, Live, Snapshot,
    TunnelListeners, listeners, resolve_listener_endpoint,
};
use crate::CurrentTunnel;
use crate::listener::Group;
use crate::socks::SocksUdpSessions;

/// 丢弃只发起取消；需要重新使用相同端口时必须等待 `close`。
#[must_use]
pub struct Listeners {
    owner: Group,
    tasks: Vec<JoinHandle<()>>,
    protocols: Protocols,
    dns_stop: CancellationToken,
    dns: Vec<JoinHandle<io::Result<()>>>,
    skipped_mixed_port: u16,
    skipped_dns: bool,
}

impl Listeners {
    /// 除可选 Mixed 端口冲突或继承的 DNS 监听失败外，任何错误都回滚整组入口。
    pub async fn bind(
        raw: &RawConfig,
        home: &Path,
        current: CurrentTunnel,
        require_mixed: bool,
        require_dns: bool,
    ) -> io::Result<Self> {
        let access =
            Arc::new(Access::new(raw).map_err(|_| invalid("invalid listener access policy"))?);
        let live: Live = Arc::new(move || Snapshot {
            tunnel: current(),
            access: access.clone(),
        });
        let mut group = Self {
            owner: Group::default(),
            tasks: Vec::new(),
            protocols: Protocols::default(),
            dns_stop: CancellationToken::new(),
            dns: Vec::new(),
            skipped_mixed_port: 0,
            skipped_dns: false,
        };
        if let Err(error) = Box::pin(group.open(raw, home, live, require_mixed, require_dns)).await
        {
            // 清理失败不能伪装成可以忽略的端口冲突。
            group.close().await?;
            return Err(error);
        }
        Ok(group)
    }

    async fn open(
        &mut self,
        raw: &RawConfig,
        home: &Path,
        live: Live,
        require_mixed: bool,
        require_dns: bool,
    ) -> io::Result<()> {
        let parsed = raw
            .parse_listeners()
            .map_err(|_| invalid("invalid listener configuration"))?;
        let options = raw.tcp_listen_options();
        let mut ports = Vec::new();
        if Inbound::ORDER.iter().any(|kind| kind.port(raw) != 0) {
            let host = listeners::bind_host(raw).await?;
            for kind in Inbound::ORDER {
                let port =
                    u16::try_from(kind.port(raw)).map_err(|_| invalid("invalid listener port"))?;
                if port == 0 {
                    continue;
                }
                let mut address = host;
                address.set_port(port);
                let tcp = ListenerKey {
                    address,
                    transport: ListenerTransport::Tcp,
                    mode: kind.socket_mode(),
                };
                let udp = ListenerKey {
                    transport: ListenerTransport::Udp,
                    ..tcp
                };
                // 成对绑定成功前不启动接收循环。UDP 失败时 TCP 在判断降级前就已释放。
                let pair = BoundListener::bind(tcp, 0, options).and_then(|listener| {
                    let socket = kind
                        .serves_udp()
                        .then(|| BoundListener::bind(udp, 0, options))
                        .transpose()?;
                    Ok((listener, socket))
                });
                match pair {
                    Ok((listener, socket)) => {
                        ports.push((tcp, kind, listener));
                        if let Some(socket) = socket {
                            ports.push((udp, kind, socket));
                        }
                    }
                    Err(error)
                        if kind == Inbound::Mixed
                            && !require_mixed
                            && error.kind() == io::ErrorKind::AddrInUse =>
                    {
                        self.skipped_mixed_port = port;
                    }
                    Err(error) => return Err(error),
                }
            }
        }

        if parsed.named_tunnels.iter().any(|listener| {
            listener.network.is_empty()
                || listener
                    .network
                    .iter()
                    .any(|network| !matches!(network.as_str(), "tcp" | "udp"))
        }) {
            return Err(invalid("invalid named tunnel network"));
        }
        let mut forwards = Vec::new();
        let mut seen = HashSet::new();
        let bindings = parsed
            .named_tunnels
            .iter()
            .flat_map(named_tunnel_bindings)
            .chain(
                parsed
                    .named_transparent
                    .iter()
                    .flat_map(named_transparent_bindings),
            )
            .chain(TunnelListeners::bindings(parsed.tunnels));
        for binding in bindings {
            if seen.contains(&binding) {
                continue;
            }
            let (listener, target) = binding.open(options).await?;
            forwards.push((listener, target, binding.address.clone()));
            seen.insert(binding);
        }

        let sessions = SocksUdpSessions::default();
        self.owner
            .scope(Box::pin(self.protocols.bind(
                raw,
                parsed.named_proxy,
                home,
                live.clone(),
                &sessions,
            )))
            .await?;
        if raw.dns.enable && !raw.dns.listen.is_empty() {
            match bind_dns(raw).await {
                Ok(listeners) => {
                    for listener in listeners {
                        let live = live.clone();
                        let stop = self.dns_stop.clone();
                        self.dns.push(tokio::spawn(async move {
                            let resolver = move || live().tunnel.resolver().clone();
                            match listener {
                                BoundListener::Tcp(tcp) => {
                                    server::serve_tcp_until(tcp, resolver, stop.cancelled()).await
                                }
                                BoundListener::Udp(udp) => {
                                    server::serve_udp_until(udp, resolver, stop.cancelled()).await
                                }
                            }
                        }));
                    }
                }
                Err(error) if require_dns => return Err(error),
                Err(_) => self.skipped_dns = true,
            }
        }
        self.owner
            .scope(async {
                for (key, kind, listener) in ports {
                    self.tasks
                        .push(listener.spawn(key, kind, live.clone(), &sessions));
                }
                for (listener, target, address) in forwards {
                    self.tasks.push(listener.spawn_forwarding(
                        target,
                        live.clone(),
                        &sessions,
                        address,
                    ));
                }
            })
            .await;
        Ok(())
    }

    pub fn is_open(&self) -> bool {
        self.tasks.iter().any(|task| !task.is_finished())
            || self.dns.iter().any(|task| !task.is_finished())
            || self.protocols.is_open()
    }

    pub fn skipped_mixed_port(&self) -> u16 {
        self.skipped_mixed_port
    }

    pub fn skipped_dns(&self) -> bool {
        self.skipped_dns
    }

    fn stop(&self) {
        self.owner.cancel();
        self.dns_stop.cancel();
        for task in &self.tasks {
            task.abort();
        }
    }

    /// 不暂停共享隧道，只等待本组已接受的握手、连接、数据报和 DNS 工作退出。
    pub async fn close(mut self) -> io::Result<()> {
        self.stop();
        self.protocols.close().await;
        let mut result = Ok(());
        for task in self.tasks.drain(..) {
            if let Err(error) = task.await
                && !error.is_cancelled()
            {
                result = Err(io::Error::other(error));
            }
        }
        for task in self.dns.drain(..) {
            result = result.and(
                task.await
                    .map_err(io::Error::other)
                    .and_then(|result| result),
            );
        }
        result.and(self.owner.wait().await)
    }
}

impl Drop for Listeners {
    fn drop(&mut self) {
        self.stop();
    }
}

async fn bind_dns(raw: &RawConfig) -> io::Result<[BoundListener; 2]> {
    let tcp = resolve_listener_endpoint(&raw.dns.listen, ListenerTransport::Tcp).await?;
    if tcp.address.port() == 0 {
        return Err(invalid("invalid DNS listener port"));
    }
    let udp = ListenerKey {
        transport: ListenerTransport::Udp,
        ..tcp
    };
    let bind =
        |key| BoundListener::bind(key, raw.dns.listen_routing_mark, raw.tcp_listen_options());
    Ok([bind(tcp)?, bind(udp)?])
}

fn invalid(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, message)
}
