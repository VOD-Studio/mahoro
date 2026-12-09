//! Socket access to an in-memory IP link. No host interface or routes are created.

use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::pin::Pin;
use std::task::{Context, Poll};

use futures_util::{Sink, Stream};
use ipnet::IpNet;
use tokio::sync::mpsc;
pub use tokio_smoltcp::TcpStream;
use tokio_smoltcp::device::AsyncDevice;
use tokio_smoltcp::smoltcp::{
    iface::Config,
    phy::{DeviceCapabilities, Medium},
    wire::{HardwareAddress, IpCidr},
};
use tokio_smoltcp::{Net, NetConfig, UdpSocket};
use tokio_util::sync::PollSender;

const QUEUE: usize = 128;

pub struct IpStack {
    v4: Option<Net>,
    v6: Option<Net>,
}

pub struct IpInput {
    v4: Option<mpsc::Sender<Vec<u8>>>,
    v6: Option<mpsc::Sender<Vec<u8>>>,
}

impl IpInput {
    pub async fn send(&self, packet: Vec<u8>) -> io::Result<()> {
        let channel = match packet.first().map(|byte| byte >> 4) {
            Some(4) => self.v4.as_ref(),
            Some(6) => self.v6.as_ref(),
            _ => None,
        };
        if let Some(channel) = channel {
            channel.send(packet).await.map_err(|_| closed_link())?;
        }
        Ok(())
    }
}

impl IpStack {
    pub fn open(addrs: &[IpNet], mtu: u16) -> (Self, IpInput, mpsc::Receiver<Vec<u8>>) {
        let (tx, rx) = mpsc::channel(QUEUE);
        let mut stack = Self { v4: None, v6: None };
        let mut input = IpInput { v4: None, v6: None };
        for addr in addrs {
            let (net, tx_input) = open_network(*addr, mtu, tx.clone());
            match addr {
                IpNet::V4(_) => {
                    stack.v4 = Some(net);
                    input.v4 = Some(tx_input);
                }
                IpNet::V6(_) => {
                    stack.v6 = Some(net);
                    input.v6 = Some(tx_input);
                }
            }
        }
        (stack, input, rx)
    }

    pub async fn connect_tcp(&self, address: SocketAddr) -> io::Result<TcpStream> {
        let stack = if address.is_ipv4() {
            &self.v4
        } else {
            &self.v6
        };
        stack
            .as_ref()
            .ok_or_else(no_address)?
            .tcp_connect(address)
            .await
    }

    pub async fn bind_udp(&self) -> io::Result<IpDatagram> {
        let v4 = match &self.v4 {
            Some(net) => Some(net.udp_bind((Ipv4Addr::UNSPECIFIED, 0).into()).await?),
            None => None,
        };
        let port = v4
            .as_ref()
            .map(UdpSocket::local_addr)
            .transpose()?
            .map_or(0, |addr| addr.port());
        let v6 = match &self.v6 {
            Some(net) => Some(net.udp_bind((Ipv6Addr::UNSPECIFIED, port).into()).await?),
            None => None,
        };
        Ok(IpDatagram { v4, v6 })
    }
}

pub struct IpDatagram {
    v4: Option<UdpSocket>,
    v6: Option<UdpSocket>,
}

impl IpDatagram {
    pub async fn send_to(&self, bytes: &[u8], address: SocketAddr) -> io::Result<usize> {
        let socket = if address.is_ipv4() {
            &self.v4
        } else {
            &self.v6
        };
        socket
            .as_ref()
            .ok_or_else(no_address)?
            .send_to(bytes, address)
            .await
    }

    pub async fn recv_from(&self, buffer: &mut [u8]) -> io::Result<(usize, SocketAddr)> {
        std::future::poll_fn(|cx| {
            for socket in self.v4.iter().chain(&self.v6) {
                if let Poll::Ready(result) = socket.poll_recv_from(cx, buffer) {
                    return Poll::Ready(result);
                }
            }
            Poll::Pending
        })
        .await
    }
}

fn no_address() -> io::Error {
    io::Error::new(
        io::ErrorKind::AddrNotAvailable,
        "IP link has no address for this family",
    )
}

fn closed_link() -> io::Error {
    io::Error::new(io::ErrorKind::BrokenPipe, "IP link has closed")
}

fn open_network(
    network: IpNet,
    mtu: u16,
    output: mpsc::Sender<Vec<u8>>,
) -> (Net, mpsc::Sender<Vec<u8>>) {
    let (tx, rx) = mpsc::channel(QUEUE);
    let mut capabilities = DeviceCapabilities::default();
    capabilities.medium = Medium::Ip;
    capabilities.max_transmission_unit = usize::from(mtu);
    let device = ChannelDevice {
        rx,
        tx: PollSender::new(output),
        capabilities,
    };
    let address: IpAddr = network.addr();
    let config = NetConfig::new(
        Config::new(HardwareAddress::Ip),
        IpCidr::new(address.into(), network.prefix_len()),
        vec![address.into()],
    );
    (Net::new(device, config), tx)
}

struct ChannelDevice {
    rx: mpsc::Receiver<Vec<u8>>,
    tx: PollSender<Vec<u8>>,
    capabilities: DeviceCapabilities,
}

impl AsyncDevice for ChannelDevice {
    fn capabilities(&self) -> &DeviceCapabilities {
        &self.capabilities
    }
}

impl Stream for ChannelDevice {
    type Item = io::Result<Vec<u8>>;

    fn poll_next(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        self.rx.poll_recv(cx).map(|packet| packet.map(Ok))
    }
}

impl Sink<Vec<u8>> for ChannelDevice {
    type Error = io::Error;

    fn poll_ready(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.tx.poll_reserve(cx).map_err(|_| closed_link())
    }

    fn start_send(mut self: Pin<&mut Self>, packet: Vec<u8>) -> io::Result<()> {
        self.tx.send_item(packet).map_err(|_| closed_link())
    }

    fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_close(mut self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.tx.close();
        Poll::Ready(Ok(()))
    }
}
