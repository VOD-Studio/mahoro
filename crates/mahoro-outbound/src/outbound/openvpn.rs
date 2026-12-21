//! OpenVPN as a shared, on-demand IP outbound.

mod carrier;
mod config;
mod dns;

use std::future::Future;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};

use mahoro_common::metadata::Metadata;
use mahoro_common::structure::StructureDecoder;
use mahoro_dns::resolver::{DnsResolver, IpFamily};
use mahoro_tun::ip_stack::{IpDatagram, IpStack, TcpStream};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::Mutex;
use tokio::task::JoinHandle;
use tokio_util::sync::{CancellationToken, WaitForCancellationFutureOwned};

use crate::adapter::{
    BoxFuture, BoxedStream, DatagramSocket, DelayHistory, DelayStore, DialContext,
    DirectIpPreference, PooledDialContext, ProxyAdapter, ProxyType, TrackedDatagram,
    resolve_direct_udp_target, with_remote_ip,
};

use self::config::Config;
use super::resolve_target_addrs;

pub(super) struct OpenVpn {
    name: String,
    config: Arc<Config>,
    link: Mutex<Option<Generation>>,
    delays: DelayStore,
}

enum Generation {
    Starting(Starting),
    Ready(Arc<Link>),
}

struct Starting {
    context: PooledDialContext,
    task: JoinHandle<io::Result<Arc<Link>>>,
}

impl Drop for Starting {
    fn drop(&mut self) {
        self.task.abort();
    }
}

struct Link {
    context: PooledDialContext,
    stack: IpStack,
    gvisor_mtu: Option<u16>,
    dns: Option<DnsResolver>,
    closed: CancellationToken,
    worker: JoinHandle<()>,
}

impl Link {
    async fn connect_tcp(&self, target: SocketAddr) -> io::Result<TcpStream> {
        tokio::select! {
            biased;
            _ = self.closed.cancelled() => Err(closed()),
            // A gVisor link below the family minimum cannot transmit a SYN.
            // The caller owns the dial deadline, while the link remains live.
            result = self.stack.connect_tcp(target), if self.mtu_allows(target) => result,
        }
    }

    fn mtu_allows(&self, target: SocketAddr) -> bool {
        self.gvisor_mtu
            .is_none_or(|mtu| match target.ip().to_canonical() {
                IpAddr::V4(_) => mtu >= 68,
                IpAddr::V6(_) => mtu >= 1280,
            })
    }

    fn check_udp_target(&self, target: SocketAddr) -> io::Result<()> {
        if !self.mtu_allows(target) {
            return Err(io::Error::new(
                io::ErrorKind::AddrNotAvailable,
                if target.ip().to_canonical().is_ipv6() {
                    "OpenVPN IPv6 requires a link MTU of at least 1280"
                } else {
                    "OpenVPN IPv4 requires a link MTU of at least 68"
                },
            ));
        }
        Ok(())
    }
}

impl Drop for Link {
    fn drop(&mut self) {
        self.closed.cancel();
        self.worker.abort();
    }
}

impl OpenVpn {
    pub(super) fn from_config(name: String, fields: &StructureDecoder<'_>) -> Result<Self, String> {
        Ok(Self {
            name,
            config: Arc::new(Config::parse(fields)?),
            link: Mutex::default(),
            delays: DelayStore::default(),
        })
    }

    pub(super) fn validate(fields: &StructureDecoder<'_>) -> Result<(), String> {
        Config::parse(fields).map(drop)
    }

    async fn ready(&self, context: &DialContext) -> io::Result<Arc<Link>> {
        let mut active = self.link.lock().await;
        if let Some(Generation::Ready(link)) = active.as_ref()
            && link.context.matches(context)
            && !link.closed.is_cancelled()
        {
            return Ok(link.clone());
        }
        if let Some(timeout) = self.config.handshake_timeout {
            if !matches!(
                active.as_ref(),
                Some(Generation::Starting(starting)) if starting.context.matches(context)
            ) {
                let config = self.config.clone();
                let context = context.clone();
                let pool_context = PooledDialContext::new(&context);
                let task = tokio::spawn(async move {
                    tokio::time::timeout(timeout, carrier::start(config, &context))
                        .await
                        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "OpenVPN handshake"))?
                });
                *active = Some(Generation::Starting(Starting {
                    context: pool_context,
                    task,
                }));
            }
            let Some(Generation::Starting(starting)) = active.as_mut() else {
                unreachable!("a starting generation was installed before awaiting its result");
            };
            let result = (&mut starting.task).await.map_err(io::Error::other);
            *active = None;
            let link = result??;
            *active = Some(Generation::Ready(link.clone()));
            Ok(link)
        } else {
            let link = carrier::start(self.config.clone(), context).await?;
            *active = Some(Generation::Ready(link.clone()));
            Ok(link)
        }
    }
}

impl ProxyAdapter for OpenVpn {
    fn name(&self) -> &str {
        &self.name
    }

    fn proxy_type(&self) -> ProxyType {
        ProxyType::OpenVpn
    }

    fn support_udp(&self) -> bool {
        true
    }

    fn is_l3_protocol(&self, _: &Metadata) -> bool {
        true
    }

    fn record_delay(&self, delay: u16) {
        self.delays.push(delay);
    }

    fn delay_history(&self) -> Vec<DelayHistory> {
        self.delays.history()
    }

    fn delay_store(&self) -> Option<&DelayStore> {
        Some(&self.delays)
    }

    fn dial_tcp<'a>(
        &'a self,
        metadata: &'a Metadata,
        context: &'a DialContext,
    ) -> BoxFuture<'a, io::Result<BoxedStream>> {
        Box::pin(async move {
            let link = self.ready(context).await?;
            let ip = metadata
                .dst_ip
                .filter(|_| link.dns.is_none() || metadata.host.is_empty());
            let addresses = addresses(
                link.dns.as_ref().unwrap_or(&context.resolver),
                &metadata.host,
                ip,
                metadata.dst_port,
                self.config.preference,
            )
            .await?;
            let prefer_v6 = self
                .config
                .preference
                .preferred()
                .map(|family| family == IpFamily::V6);
            let (io, target) = context
                .dialer
                .dial_tcp_with(&addresses, prefer_v6, |target| {
                    let link = link.clone();
                    async move { Ok((link.connect_tcp(target).await?, target)) }
                })
                .await?;
            Ok(with_remote_ip(
                Box::new(StackStream::new(io, &link.closed, Some(link.clone()))),
                Some(target.ip()),
            ))
        })
    }

    fn dial_datagram<'a>(
        &'a self,
        metadata: &'a Metadata,
        context: &'a DialContext,
    ) -> BoxFuture<'a, io::Result<TrackedDatagram>> {
        Box::pin(async move {
            let link = self.ready(context).await?;
            let destination =
                udp_target(&link, &context.resolver, metadata, self.config.preference).await?;
            let socket = link.stack.bind_udp().await?;
            Ok(TrackedDatagram {
                socket: Box::new(StackDatagram {
                    socket,
                    link,
                    resolver: context.resolver.clone(),
                    preference: self.config.preference,
                }),
                destination,
                direct_ip_preference: None,
                chain: crate::adapter::display_chain(self.name()),
                provider_chain: crate::adapter::provider_chain(self.provider_name()),
                remote_destination: self.config.server.clone(),
            })
        })
    }
}

async fn udp_target(
    link: &Link,
    resolver: &DnsResolver,
    metadata: &Metadata,
    preference: DirectIpPreference,
) -> io::Result<SocketAddr> {
    if let Some(dns) = &link.dns {
        let mut target = metadata.pure();
        if !target.host.is_empty() {
            target.dst_ip = None;
        }
        return resolve_direct_udp_target(dns, &target, preference).await;
    }
    resolve_direct_udp_target(resolver, metadata, preference).await
}

async fn addresses(
    resolver: &DnsResolver,
    host: &str,
    ip: Option<IpAddr>,
    port: u16,
    preference: DirectIpPreference,
) -> io::Result<Vec<SocketAddr>> {
    if ip.is_none()
        && host.parse::<IpAddr>().is_err()
        && let Some(family) = preference.only()
    {
        return Ok(resolver
            .resolve_real_ip_family(host, family)
            .await
            .map_err(io::Error::other)?
            .ips
            .into_iter()
            .map(|ip| SocketAddr::new(ip, port))
            .collect());
    }
    resolve_target_addrs(host, ip, port, resolver).await
}

fn closed() -> io::Error {
    io::Error::new(io::ErrorKind::ConnectionAborted, "OpenVPN link has closed")
}

struct StackStream {
    io: TcpStream,
    read_closed: Pin<Box<WaitForCancellationFutureOwned>>,
    write_closed: Pin<Box<WaitForCancellationFutureOwned>>,
    _link: Option<Arc<Link>>,
}

impl StackStream {
    fn new(io: TcpStream, closed: &CancellationToken, link: Option<Arc<Link>>) -> Self {
        Self {
            io,
            read_closed: Box::pin(closed.clone().cancelled_owned()),
            write_closed: Box::pin(closed.clone().cancelled_owned()),
            _link: link,
        }
    }
}

impl AsyncRead for StackStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buffer: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if self.read_closed.as_mut().poll(cx).is_ready() {
            return Poll::Ready(Err(closed()));
        }
        Pin::new(&mut self.io).poll_read(cx, buffer)
    }
}

impl AsyncWrite for StackStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<io::Result<usize>> {
        if self.write_closed.as_mut().poll(cx).is_ready() {
            return Poll::Ready(Err(closed()));
        }
        Pin::new(&mut self.io).poll_write(cx, bytes)
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if self.write_closed.as_mut().poll(cx).is_ready() {
            return Poll::Ready(Err(closed()));
        }
        Pin::new(&mut self.io).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if self.write_closed.as_mut().poll(cx).is_ready() {
            return Poll::Ready(Ok(()));
        }
        Pin::new(&mut self.io).poll_shutdown(cx)
    }
}

struct StackDatagram {
    socket: IpDatagram,
    link: Arc<Link>,
    resolver: Arc<DnsResolver>,
    preference: DirectIpPreference,
}

impl DatagramSocket for StackDatagram {
    fn resolve_target<'a>(
        &'a self,
        metadata: &'a Metadata,
    ) -> Option<BoxFuture<'a, io::Result<SocketAddr>>> {
        Some(Box::pin(udp_target(
            &self.link,
            &self.resolver,
            metadata,
            self.preference,
        )))
    }

    fn send_to<'a>(
        &'a self,
        payload: &'a [u8],
        target: SocketAddr,
    ) -> BoxFuture<'a, io::Result<usize>> {
        Box::pin(async move {
            self.link.check_udp_target(target)?;
            tokio::select! {
                biased;
                _ = self.link.closed.cancelled() => Err(closed()),
                result = self.socket.send_to(payload, target) => result,
            }
        })
    }

    fn recv_from<'a>(
        &'a self,
        buffer: &'a mut [u8],
    ) -> BoxFuture<'a, io::Result<(usize, SocketAddr)>> {
        Box::pin(async move {
            tokio::select! {
                biased;
                _ = self.link.closed.cancelled() => Err(closed()),
                result = self.socket.recv_from(buffer) => result,
            }
        })
    }
}
