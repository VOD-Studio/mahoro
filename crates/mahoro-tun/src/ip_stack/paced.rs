//! In-memory TCP/IP link with a per-connection congestion controller.

use std::collections::VecDeque;
use std::io;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
use std::task::{Context, Poll, ready};
use std::time::Duration;

use ipnet::IpNet;
use tcpip::drive::{Read, Write};
use tcpip::tcp::Keepalive;
use tcpip::{Clock, Interface, Local, Port, Prefix, Received, Route, TcpOptions, Transmit};
use tokio::sync::mpsc;
use tokio::task::JoinSet;
use tokio_util::sync::PollSender;

use super::{TcpCongestion, closed_link};

pub(super) struct Stack {
    io: tcpip::Stack,
    tcp: TcpOptions,
    _driver: JoinSet<io::Result<()>>,
}

impl Stack {
    pub(super) fn open(
        addresses: &[IpNet],
        mtu: u16,
        controller: TcpCongestion,
        incoming: mpsc::Receiver<Vec<u8>>,
        outgoing: mpsc::Sender<Vec<u8>>,
    ) -> io::Result<Self> {
        let mut seed = [0; 32];
        getrandom::fill(&mut seed).map_err(|error| io::Error::other(error.to_string()))?;
        let clock = Clock::real();
        let io = tcpip::Stack::builder(seed)
            .clock(clock.clone())
            .build(clock.now());
        let interface = io.add_interface(Interface::ip().mtu(usize::from(mtu)))?;
        for address in addresses {
            let prefix =
                Prefix::new(address.addr(), address.prefix_len()).map_err(io::Error::other)?;
            interface.add_address(prefix)?;
        }
        for (present, default) in [
            (
                addresses
                    .iter()
                    .any(|address| matches!(address, IpNet::V4(_))),
                Ipv4Addr::UNSPECIFIED.into(),
            ),
            (
                addresses
                    .iter()
                    .any(|address| matches!(address, IpNet::V6(_))),
                Ipv6Addr::UNSPECIFIED.into(),
            ),
        ] {
            if present {
                let prefix = Prefix::new(default, 0).map_err(io::Error::other)?;
                io.add_route(prefix, Route::through(&interface))?;
            }
        }
        let mut driver = JoinSet::new();
        driver.spawn(tcpip::drive(
            interface.port(0),
            ChannelInput {
                input: incoming,
                packets: Vec::with_capacity(32),
            },
            ChannelOutput {
                output: PollSender::new(outgoing),
                pending: VecDeque::new(),
            },
        ));
        let tcp = TcpOptions {
            congestion: controller.algorithm(),
            keepalive: Some(Keepalive {
                idle: Duration::from_secs(15),
                interval: Duration::from_secs(15),
                probes: 9,
            }),
            ..TcpOptions::default()
        };
        Ok(Self {
            io,
            tcp,
            _driver: driver,
        })
    }

    pub(super) async fn connect_tcp(
        &self,
        destination: SocketAddr,
    ) -> io::Result<tcpip::TcpStream> {
        Ok(self
            .io
            .tcp_connect(None, destination, self.tcp.clone())
            .await?)
    }

    pub(super) fn bind_udp(&self) -> io::Result<tcpip::UdpSocket> {
        Ok(self.io.udp_bind(Local::Port(0), Default::default())?)
    }
}

struct ChannelInput {
    input: mpsc::Receiver<Vec<u8>>,
    packets: Vec<Vec<u8>>,
}

impl Read for ChannelInput {
    fn poll_read(
        &mut self,
        cx: &mut Context<'_>,
        port: &Port,
        clock: &Clock,
    ) -> Poll<io::Result<usize>> {
        let count = ready!(self.input.poll_recv_many(cx, &mut self.packets, 32));
        if count == 0 {
            return Poll::Ready(Err(closed_link()));
        }
        port.input(
            clock.now(),
            self.packets.iter().map(|packet| Received::borrowed(packet)),
        );
        self.packets.clear();
        Poll::Ready(Ok(count))
    }
}

struct ChannelOutput {
    output: PollSender<Vec<u8>>,
    pending: VecDeque<Vec<u8>>,
}

impl Write for ChannelOutput {
    fn poll_writable(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        while !self.pending.is_empty() {
            ready!(self.output.poll_reserve(cx)).map_err(|_| closed_link())?;
            if let Some(packet) = self.pending.pop_front() {
                self.output.send_item(packet).map_err(|_| closed_link())?;
            }
        }
        Poll::Ready(Ok(()))
    }

    fn write(&mut self, packets: &[Transmit<'_>]) -> io::Result<()> {
        for packet in packets {
            let len =
                packet.head.len() + packet.body.iter().map(|piece| piece.len()).sum::<usize>();
            let mut bytes = Vec::with_capacity(len);
            bytes.extend_from_slice(packet.head);
            for piece in packet.body {
                bytes.extend_from_slice(piece);
            }
            self.pending.push_back(bytes);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn active_connection_uses_selected_congestion_controller() -> io::Result<()> {
        for (controller, name) in [
            (TcpCongestion::Reno, "reno"),
            (TcpCongestion::Cubic, "cubic"),
            (TcpCongestion::Bbr, "bbr1"),
            (TcpCongestion::Bbr3, "bbr"),
        ] {
            let (to_server, server_input) = mpsc::channel(16);
            let (to_client, client_input) = mpsc::channel(16);
            let client = Stack::open(
                &["10.117.0.2/32".parse().unwrap()],
                1408,
                controller,
                client_input,
                to_server,
            )?;
            let server = Stack::open(
                &["10.117.0.1/32".parse().unwrap()],
                1408,
                controller,
                server_input,
                to_client,
            )?;
            let address = "10.117.0.1:65321".parse().unwrap();
            let listener = server
                .io
                .tcp_listen(Local::Addr(address), Default::default())?;
            let connect = client.connect_tcp(address);
            let accept = async { listener.accept().await?.accept().await };
            let (connected, _accepted) = tokio::time::timeout(Duration::from_secs(3), async {
                tokio::try_join!(connect, async { accept.await.map_err(io::Error::from) })
            })
            .await??;
            assert_eq!(connected.info().congestion, name);
        }
        Ok(())
    }

    #[tokio::test]
    async fn tcp_crosses_the_minimum_ipv4_mtu_with_timestamps() -> io::Result<()> {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let mtu = 68;
        let (client_output, mut from_client) = mpsc::channel::<Vec<u8>>(16);
        let (server_output, mut from_server) = mpsc::channel::<Vec<u8>>(16);
        let (to_client, client_input) = mpsc::channel(16);
        let (to_server, server_input) = mpsc::channel(16);
        let client = Stack::open(
            &["10.117.0.2/32".parse().unwrap()],
            mtu,
            TcpCongestion::Cubic,
            client_input,
            client_output,
        )?;
        let server = Stack::open(
            &["10.117.0.1/32".parse().unwrap()],
            mtu,
            TcpCongestion::Cubic,
            server_input,
            server_output,
        )?;
        let mut bridge = JoinSet::new();
        bridge.spawn(async move {
            while let Some(packet) = from_client.recv().await {
                assert!(
                    packet.len() <= usize::from(mtu),
                    "client IP length {}",
                    packet.len()
                );
                to_server.send(packet).await.unwrap();
            }
        });
        bridge.spawn(async move {
            while let Some(packet) = from_server.recv().await {
                assert!(
                    packet.len() <= usize::from(mtu),
                    "server IP length {}",
                    packet.len()
                );
                to_client.send(packet).await.unwrap();
            }
        });
        let address = "10.117.0.1:65321".parse().unwrap();
        let listener = server
            .io
            .tcp_listen(Local::Addr(address), Default::default())?;
        let connect = async {
            let mut client = client.connect_tcp(address).await?;
            let data = [0x97; 4096];
            client.write_all(&data).await?;
            let mut response = [0; 4096];
            client.read_exact(&mut response).await?;
            assert_eq!(data, response);
            Ok::<_, io::Error>(())
        };
        let accept = async {
            let mut server = listener.accept().await?.accept().await?;
            let mut data = [0; 4096];
            server.read_exact(&mut data).await?;
            server.write_all(&data).await?;
            Ok::<_, io::Error>(())
        };
        tokio::time::timeout(Duration::from_secs(8), async {
            tokio::try_join!(connect, accept)
        })
        .await??;
        Ok(())
    }
}
