//! A host TUN interface served by a userspace TCP/IP stack.
//!
//! The stack takes packets to every destination, the way the forwarders of sing-tun's gVisor
//! stack do: the host's connections arrive as streams bound to the address they were opened
//! to, its datagrams with their original destination, and its echo requests as pings to answer.

use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
#[cfg(any(
    target_os = "linux",
    target_os = "android",
    target_os = "macos",
    target_os = "ios"
))]
use std::os::fd::OwnedFd;
use std::sync::Arc;

use ipnet::IpNet;
use tcpip::{Clock, Interface, ListenOptions, Local, Prefix, Route, TcpOptions, UdpOptions};
use tokio::task::JoinSet;

pub use bytes::Bytes;
pub use tcpip::buffer::Pool as BufferPool;
pub use tcpip::{Datagram, Ping, Pings, TcpListener, TcpStream, UdpSocket};

#[cfg(target_os = "linux")]
mod fd;
#[cfg(target_os = "linux")]
pub use fd::{TunFdOptions, TunHealthCounters};
mod loopback;
#[cfg(any(windows, test))]
mod windows;
#[cfg(windows)]
pub use windows::network::WindowsNetwork;

/// How a TUN interface is created.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DeviceConfig {
    /// The interface name.
    pub name: String,
    /// The MTU of the interface and of the stack behind it.
    pub mtu: u32,
    /// The host's addresses on the interface, each with a route to its subnet.
    pub addresses: Vec<IpNet>,
    /// Whether the interface hands over TCP and UDP segments larger than the MTU whole.
    pub offload: bool,
    /// Destinations whose TCP traffic is returned to the host with the IP addresses swapped.
    pub loopback_addresses: Vec<IpAddr>,
}

/// The congestion controller of the connections the stack accepts.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Congestion {
    Reno,
    Cubic,
    /// BBR v3.
    Bbr,
    /// BBR v1.
    BbrV1,
}

/// An open TUN interface and the stack that answers for every address behind it.
pub struct TunDevice {
    // 系统管理的原始 IP 队列只有驱动持有 fd，不能通过接口名配置路由。
    device: Option<xtun::Device>,
    stack: tcpip::Stack,
    drivers: JoinSet<io::Result<()>>,
}

/// The routes installed on this interface. Retain the device until they are
/// removed so partial setup, cancellation and normal shutdown share cleanup.
#[cfg(any(target_os = "macos", target_os = "ios", windows))]
pub struct InstalledRoutes {
    device: xtun::Device,
    routes: Vec<(IpNet, IpAddr)>,
    #[cfg(windows)]
    strict: Option<windows::strict::StrictRoutes>,
    #[cfg(windows)]
    dns_cache: Option<windows::dns::ResolverCache>,
}

#[cfg(any(target_os = "macos", target_os = "ios", windows))]
impl Drop for InstalledRoutes {
    fn drop(&mut self) {
        for (network, gateway) in self.routes.drain(..).rev() {
            let _ = self.device.remove_route(network, Some(gateway));
        }
    }
}

impl TunDevice {
    /// Creates the interface, brings it up with its addresses and starts the stack on it.
    pub fn open(config: &DeviceConfig) -> io::Result<Self> {
        let mut builder = xtun::Tun::builder().mtu(config.mtu);
        #[cfg(target_env = "ohos")]
        {
            builder = builder.uring(xtun::Uring::Off);
        }
        #[cfg(any(target_os = "macos", target_os = "ios"))]
        {
            // The utun driver chooses a free unit for an unsupported alias.
            // A manual point-to-point interface has no extra IPv4 subnet route.
            builder = builder.prefix_routes(false);
            if explicit_utun_unit(&config.name) {
                builder = builder.name(config.name.clone());
            }
        }
        #[cfg(windows)]
        {
            builder = builder
                .name(config.name.clone())
                .tunnel_type("Meta")
                .guid(windows::adapter_guid(&config.name))
                .ring_capacity(0x800000)
                .reuse(true);
            if config.addresses.iter().any(|net| net.addr().is_ipv6()) {
                builder = builder.mtu_v6(config.mtu);
            }
        }
        #[cfg(not(any(target_os = "macos", target_os = "ios", windows)))]
        {
            builder = builder.name(config.name.clone()).offload(config.offload);
        }
        #[cfg(not(windows))]
        for address in &config.addresses {
            builder = builder.address(*address);
        }
        #[cfg(windows)]
        let (device, queues) = builder.build().map_err(windows::adapter_error)?;
        #[cfg(windows)]
        windows::configure_addresses(
            &config.addresses,
            |address| device.set_address(address),
            |address| device.add_address(address),
        )?;
        #[cfg(not(windows))]
        let (device, queues) = builder.build()?;
        Self::start_stack(device, queues, config.mtu, &config.loopback_addresses)
    }

    /// Starts the stack on a queue whose interface was configured by its owner.
    #[cfg(any(
        target_os = "linux",
        target_os = "android",
        target_os = "macos",
        target_os = "ios"
    ))]
    pub fn from_fd(fd: OwnedFd, mtu: u32, loopback_addresses: &[IpAddr]) -> io::Result<Self> {
        #[cfg(target_os = "linux")]
        {
            Self::from_fd_with_options(fd, mtu, loopback_addresses, TunFdOptions::default())
        }
        #[cfg(not(target_os = "linux"))]
        {
            let (device, queue) = xtun::Device::from_fd(fd)?;
            Self::start_stack(device, vec![queue], mtu, loopback_addresses)
        }
    }

    fn build_stack(
        mtu: u32,
        ports: usize,
        offload: tcpip::Offload,
    ) -> io::Result<(tcpip::Stack, Interface)> {
        let mut seed = [0; 32];
        getrandom::fill(&mut seed).map_err(|error| io::Error::other(error.to_string()))?;
        let clock = Clock::real();
        let builder = tcpip::Stack::builder(seed).clock(clock.clone());
        #[cfg(any(target_env = "ohos", target_os = "android"))]
        let builder = {
            // Mobile embeds run a single TUN queue without GSO and a small worker pool;
            // cap idle buffer retention (~1.75 MiB) and shard count without throttling live I/O.
            builder.pool_keep([128, 32, 16]).shards(16)
        };
        let stack = builder.build(clock.now());
        let mtu = usize::try_from(mtu).map_err(io::Error::other)?;
        let interface = stack.add_interface(
            Interface::ip()
                .mtu(mtu)
                .ports(ports)
                .offload(offload)
                .any_address(true),
        )?;
        for default in [Ipv4Addr::UNSPECIFIED.into(), Ipv6Addr::UNSPECIFIED.into()] {
            let prefix = Prefix::new(default, 0).map_err(io::Error::other)?;
            stack.add_route(prefix, Route::through(&interface))?;
        }
        Ok((stack, interface))
    }

    fn start_stack(
        device: xtun::Device,
        queues: Vec<xtun::Queue>,
        mtu: u32,
        loopback_addresses: &[IpAddr],
    ) -> io::Result<Self> {
        let (stack, interface) =
            Self::build_stack(mtu, queues.len(), tcpip::xtun::offload(&device))?;
        let mut drivers = JoinSet::new();
        let loopback =
            (!loopback_addresses.is_empty()).then(|| Arc::<[IpAddr]>::from(loopback_addresses));
        for (index, queue) in queues.into_iter().enumerate() {
            let (reader, writer) = queue.split()?;
            let port = interface.port(index);
            if let Some(addresses) = &loopback {
                drivers.spawn(loopback::drive(port, reader, writer, addresses.clone()));
            } else {
                drivers.spawn(tcpip::drive(port, reader, writer));
            }
        }
        Ok(Self {
            device: Some(device),
            stack,
            drivers,
        })
    }

    /// The interface name the system gave the device.
    pub fn name(&self) -> io::Result<String> {
        self.device
            .as_ref()
            .ok_or(io::ErrorKind::Unsupported)?
            .name()
    }

    /// The kernel index of the open interface.
    #[cfg(any(target_os = "linux", target_os = "android"))]
    pub fn index(&self) -> u32 {
        self.device.as_ref().map_or(0, xtun::Device::index)
    }

    /// Install the host routes associated with this device.
    #[cfg(any(target_os = "macos", target_os = "ios", windows))]
    pub fn install_routes(&self, routes: Vec<(IpNet, IpAddr)>) -> io::Result<InstalledRoutes> {
        let device = self.device.as_ref().ok_or(io::ErrorKind::Unsupported)?;
        let mut installed = InstalledRoutes {
            device: device.clone(),
            routes: Vec::with_capacity(routes.len()),
            #[cfg(windows)]
            strict: None,
            #[cfg(windows)]
            dns_cache: None,
        };
        for (prefix, gateway) in routes {
            device.add_route(prefix, Some(gateway)).map_err(|error| {
                io::Error::new(error.kind(), format!("add route: {prefix}: {error}"))
            })?;
            installed.routes.push((prefix, gateway));
        }
        Ok(installed)
    }

    /// Takes every TCP connection the host opens through the interface.
    pub fn listen_tcp(&self, congestion: Option<Congestion>) -> io::Result<TcpListener> {
        let mut connection = TcpOptions::default();
        if let Some(congestion) = congestion {
            use tcpip::tcp::congestion::Algorithm;

            connection.congestion = match congestion {
                Congestion::Reno => Algorithm::Reno,
                Congestion::Cubic => Algorithm::Cubic,
                Congestion::Bbr => Algorithm::Bbr,
                Congestion::BbrV1 => crate::bbr_v1::algorithm(),
            };
        }
        Ok(self.stack.tcp_listen(
            Local::Any,
            ListenOptions {
                connection,
                ..ListenOptions::default()
            },
        )?)
    }

    /// Takes every UDP datagram the host sends through the interface. Answers go out from
    /// the address and port each datagram names as its source.
    pub fn bind_udp(&self) -> io::Result<UdpSocket> {
        Ok(self.stack.udp_bind(Local::Any, UdpOptions::default())?)
    }

    /// The echo requests the host sends through the interface.
    pub fn pings(&self) -> io::Result<Pings> {
        Ok(self.stack.pings()?)
    }

    /// Returns a handle to the userspace stack's shared payload buffer pool.
    pub fn buffer_pool(&self) -> BufferPool {
        self.stack.pool().clone()
    }

    /// Drops idle payload blocks beyond `keep` for each size class and returns the bytes freed.
    pub fn trim_buffers(&self, keep: [usize; 3]) -> usize {
        self.stack.pool().trim(keep)
    }

    /// Stops the stack and releases the device after the packet queues stop.
    pub async fn close(self) {
        let _ = self.close_checked().await;
    }

    /// 主动撤销不是错误。即使某条队列已提前失效，也必须等所有驱动归还描述符。
    pub async fn close_checked(mut self) -> io::Result<()> {
        self.drivers.abort_all();
        let mut result = Ok(());
        while let Some(exit) = self.drivers.join_next().await {
            let status = match exit {
                Ok(status) => status,
                Err(error) if error.is_cancelled() => continue,
                Err(error) => Err(io::Error::other(error)),
            };
            result = result.and(status);
        }
        drop(self.device);
        result
    }
}

#[cfg(any(target_os = "macos", target_os = "ios", test))]
fn explicit_utun_unit(name: &str) -> bool {
    name.strip_prefix("utun")
        .and_then(|suffix| suffix.parse::<i16>().ok())
        .is_some_and(|unit| unit >= 0)
}

#[cfg(test)]
mod apple_tests {
    use super::explicit_utun_unit;

    #[test]
    fn only_numbered_utun_units_are_requested_explicitly() {
        for name in ["utun0", "utun7", "utun32767"] {
            assert!(explicit_utun_unit(name), "{name}");
        }
        for name in ["Meta", "utun", "utun-1", "utun32768", "utun1a"] {
            assert!(!explicit_utun_unit(name), "{name}");
        }
    }
}
