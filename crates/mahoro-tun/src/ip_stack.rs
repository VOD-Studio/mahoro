//! Socket access to an in-memory IP link. No host interface or routes are created.

use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::pin::Pin;
use std::task::{Context, Poll};

use futures_util::{Sink, Stream};
use ipnet::IpNet;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::sync::{mpsc, oneshot};
use tokio_smoltcp::device::AsyncDevice;
use tokio_smoltcp::smoltcp::{
    iface::Config,
    phy::{DeviceCapabilities, Medium},
    wire::{HardwareAddress, IpCidr},
};
use tokio_smoltcp::{Net, NetConfig, UdpSocket};
use tokio_util::sync::PollSender;

mod paced;

const QUEUE: usize = 128;

#[derive(Clone, Copy, Debug)]
pub enum TcpCongestion {
    Reno,
    Cubic,
    Bbr,
    Bbr3,
}

impl TcpCongestion {
    pub(crate) fn algorithm(self) -> tcpip::tcp::congestion::Algorithm {
        use tcpip::tcp::congestion::Algorithm;

        match self {
            Self::Reno => Algorithm::Reno,
            Self::Cubic => Algorithm::Cubic,
            Self::Bbr => crate::bbr_v1::algorithm(),
            Self::Bbr3 => Algorithm::Bbr,
        }
    }
}

pub trait IpStream: AsyncRead + AsyncWrite + Send + Unpin {}
impl<T: AsyncRead + AsyncWrite + Send + Unpin> IpStream for T {}
pub type TcpStream = Box<dyn IpStream>;

pub struct IpStack(Stack);

enum Stack {
    Smoltcp(SmoltcpStack),
    Paced(paced::Stack),
}

struct SmoltcpStack {
    v4: Option<Network>,
    v6: Option<Network>,
}

struct Network {
    net: Net,
    // The reactor checks Net::drop between batches, not while send_all is
    // blocked on a full output queue. Wake the pending sink in that case.
    _lifetime: oneshot::Receiver<()>,
}

pub struct IpInput {
    v4: Option<mpsc::Sender<Vec<u8>>>,
    v6: Option<mpsc::Sender<Vec<u8>>>,
}

impl IpInput {
    pub async fn send(&self, packet: Vec<u8>) -> io::Result<()> {
        if let Some(channel) = self.channel(&packet) {
            channel.send(packet).await.map_err(|_| closed_link())?;
        }
        Ok(())
    }

    /// Offers a packet to the receive queue, dropping it if the queue is full.
    pub fn try_send(&self, packet: Vec<u8>) -> io::Result<()> {
        if let Some(channel) = self.channel(&packet) {
            match channel.try_send(packet) {
                Ok(()) | Err(mpsc::error::TrySendError::Full(_)) => {}
                Err(mpsc::error::TrySendError::Closed(_)) => return Err(closed_link()),
            }
        }
        Ok(())
    }

    fn channel(&self, packet: &[u8]) -> Option<&mpsc::Sender<Vec<u8>>> {
        match packet.first().map(|byte| byte >> 4) {
            Some(4) => self.v4.as_ref(),
            Some(6) => self.v6.as_ref(),
            _ => None,
        }
    }
}

impl IpStack {
    pub fn open(
        addrs: &[IpNet],
        mtu: u16,
        congestion: Option<TcpCongestion>,
    ) -> io::Result<(Self, IpInput, mpsc::Receiver<Vec<u8>>)> {
        let (tx, rx) = mpsc::channel(QUEUE);
        if let Some(congestion) = congestion {
            let (input, incoming) = mpsc::channel(QUEUE);
            let stack = paced::Stack::open(addrs, mtu, congestion, incoming, tx)?;
            let input = IpInput {
                v4: Some(input.clone()),
                v6: Some(input),
            };
            return Ok((Self(Stack::Paced(stack)), input, rx));
        }
        let mut stack = SmoltcpStack { v4: None, v6: None };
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
        Ok((Self(Stack::Smoltcp(stack)), input, rx))
    }

    pub async fn connect_tcp(&self, address: SocketAddr) -> io::Result<TcpStream> {
        match &self.0 {
            Stack::Smoltcp(stack) => Ok(Box::new(stack.connect_tcp(address).await?)),
            Stack::Paced(stack) => Ok(Box::new(stack.connect_tcp(address).await?)),
        }
    }

    pub async fn bind_udp(&self) -> io::Result<IpDatagram> {
        match &self.0 {
            Stack::Smoltcp(stack) => Ok(IpDatagram(Datagram::Smoltcp(stack.bind_udp().await?))),
            Stack::Paced(stack) => Ok(IpDatagram(Datagram::Paced(stack.bind_udp()?))),
        }
    }
}

impl SmoltcpStack {
    async fn connect_tcp(&self, address: SocketAddr) -> io::Result<tokio_smoltcp::TcpStream> {
        let stack = if address.is_ipv4() {
            &self.v4
        } else {
            &self.v6
        };
        stack
            .as_ref()
            .ok_or_else(no_address)?
            .net
            .tcp_connect(address)
            .await
    }

    async fn bind_udp(&self) -> io::Result<SmoltcpDatagram> {
        if self.v4.is_none() && self.v6.is_none() {
            return Err(no_address());
        }
        let v4 = match &self.v4 {
            Some(Network { net, .. }) => {
                Some(net.udp_bind((Ipv4Addr::UNSPECIFIED, 0).into()).await?)
            }
            None => None,
        };
        let port = v4
            .as_ref()
            .map(UdpSocket::local_addr)
            .transpose()?
            .map_or(0, |addr| addr.port());
        let v6 = match &self.v6 {
            Some(Network { net, .. }) => {
                Some(net.udp_bind((Ipv6Addr::UNSPECIFIED, port).into()).await?)
            }
            None => None,
        };
        Ok(SmoltcpDatagram { v4, v6 })
    }
}

pub struct IpDatagram(Datagram);

enum Datagram {
    Smoltcp(SmoltcpDatagram),
    Paced(tcpip::UdpSocket),
}

struct SmoltcpDatagram {
    v4: Option<UdpSocket>,
    v6: Option<UdpSocket>,
}

impl IpDatagram {
    pub async fn send_to(&self, bytes: &[u8], address: SocketAddr) -> io::Result<usize> {
        match &self.0 {
            Datagram::Smoltcp(socket) => socket.send_to(bytes, address).await,
            Datagram::Paced(socket) => {
                socket
                    .send_to(bytes::Bytes::copy_from_slice(bytes), address)
                    .await?;
                Ok(bytes.len())
            }
        }
    }

    pub async fn recv_from(&self, buffer: &mut [u8]) -> io::Result<(usize, SocketAddr)> {
        match &self.0 {
            Datagram::Smoltcp(socket) => socket.recv_from(buffer).await,
            Datagram::Paced(socket) => {
                let packet = socket.recv().await?;
                let length = buffer.len().min(packet.payload.len());
                buffer[..length].copy_from_slice(&packet.payload[..length]);
                Ok((length, packet.src))
            }
        }
    }
}

impl SmoltcpDatagram {
    async fn send_to(&self, bytes: &[u8], address: SocketAddr) -> io::Result<usize> {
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

    async fn recv_from(&self, buffer: &mut [u8]) -> io::Result<(usize, SocketAddr)> {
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
) -> (Network, mpsc::Sender<Vec<u8>>) {
    let (stop, lifetime) = oneshot::channel();
    let (tx, rx) = mpsc::channel(QUEUE);
    let mut capabilities = DeviceCapabilities::default();
    capabilities.medium = Medium::Ip;
    capabilities.max_transmission_unit = usize::from(mtu);
    let device = ChannelDevice {
        stop,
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
    let network = Network {
        net: Net::new(device, config),
        _lifetime: lifetime,
    };
    (network, tx)
}

struct ChannelDevice {
    stop: oneshot::Sender<()>,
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
        match self.tx.poll_reserve(cx) {
            Poll::Pending if self.stop.poll_closed(cx).is_ready() => {
                Poll::Ready(Err(closed_link()))
            }
            result => result.map_err(|_| closed_link()),
        }
    }

    fn start_send(mut self: Pin<&mut Self>, packet: Vec<u8>) -> io::Result<()> {
        self.tx.send_item(packet).map_err(|_| closed_link())
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.tx)
            .poll_flush(cx)
            .map_err(|_| closed_link())
    }

    fn poll_close(mut self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.tx.close();
        Poll::Ready(Ok(()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;
    use tokio::time::timeout;

    #[tokio::test]
    async fn udp_bind_requires_a_configured_address_family() {
        let (stack, _input, _output) = IpStack::open(&[], 1400, None).unwrap();
        let error = stack.bind_udp().await.err().unwrap();
        assert_eq!(error.kind(), io::ErrorKind::AddrNotAvailable);
    }

    #[tokio::test]
    async fn dropping_stack_before_first_poll_closes_both_drivers() {
        let addresses = [
            "10.5.0.1/24".parse().unwrap(),
            "fd00::1/64".parse().unwrap(),
        ];
        let (stack, input, mut output) = IpStack::open(&addresses, 1400, None).unwrap();
        // A current-thread runtime has not polled either driver yet. Keep
        // the input handles alive as an upstream packet pump would.
        drop(stack);
        assert_eq!(
            timeout(Duration::from_secs(1), output.recv())
                .await
                .unwrap(),
            None
        );
        for version in [4, 6] {
            assert_eq!(
                input.try_send(vec![version << 4]).unwrap_err().kind(),
                io::ErrorKind::BrokenPipe
            );
        }
    }

    #[tokio::test]
    async fn closing_input_retires_the_output_queue() {
        let addresses = ["10.5.0.1/24".parse().unwrap()];
        let (_stack, input, mut output) = IpStack::open(&addresses, 1400, None).unwrap();
        tokio::task::yield_now().await;
        drop(input);
        assert_eq!(
            timeout(Duration::from_secs(1), output.recv())
                .await
                .unwrap(),
            None
        );
    }

    #[tokio::test]
    async fn dropping_stack_interrupts_a_full_output_queue() {
        let (tx, mut output) = mpsc::channel(1);
        tx.try_send(vec![0]).unwrap();
        let (network, input) = open_network("10.5.0.1/24".parse().unwrap(), 1400, tx);
        let socket = network
            .net
            .udp_bind("0.0.0.0:0".parse().unwrap())
            .await
            .unwrap();
        socket
            .send_to(b"queued", "10.5.0.2:53".parse().unwrap())
            .await
            .unwrap();
        tokio::task::yield_now().await;
        drop(network);
        timeout(Duration::from_secs(1), input.closed())
            .await
            .unwrap();
        assert_eq!(output.recv().await, Some(vec![0]));
        assert_eq!(output.recv().await, None);
    }
}
