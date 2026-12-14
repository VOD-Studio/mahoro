//! Loopback TCP and UDP echo over one authenticated Mieru TCP or UDP carrier.

use std::env;
use std::future::Future;
use std::io;
use std::net::{Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use mieru_framing_rs::tcp_session::{
    ConnectTarget, MultiplexClient, SessionRequest, SingleSessionClient,
};
use mieru_framing_rs::tcp_session::{SingleSessionListener, udp};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, copy_bidirectional};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::time::timeout;

const USERNAME: &str = "udp-fixture";
const PASSWORD: &[u8] = b"fixture-password";

#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut args = env::args().skip(1);
    let mode = args.next().ok_or("expected server or client")?;
    let ports = args.map(|arg| arg.parse()).collect::<Result<Vec<_>, _>>()?;
    let work = async {
        match (mode.as_str(), ports.as_slice()) {
            ("server", &[tcp, a, b]) => serve(tcp, [a, b]).await,
            ("client", &[proxy, tcp, a, b]) => client(proxy, tcp, [a, b]).await,
            ("server-udp", &[tcp, a, b]) => serve_packet(tcp, [a, b]).await,
            ("client-udp", &[proxy, tcp, a, b]) => client_packet(proxy, tcp, [a, b]).await,
            _ => Err(io::Error::new(io::ErrorKind::InvalidInput, "fixture ports")),
        }
    };
    timeout(Duration::from_secs(14), work).await??;
    Ok(())
}

fn loopback(port: u16) -> SocketAddr {
    (Ipv4Addr::LOCALHOST, port).into()
}

async fn serve(tcp_port: u16, udp_ports: [u16; 2]) -> io::Result<()> {
    let listener = TcpListener::bind(loopback(0)).await?;
    let credentials = SingleSessionListener::new(USERNAME, PASSWORD)?;
    println!("{}", listener.local_addr()?.port());
    let (carrier, _) = listener.accept().await?;
    credentials
        .serve_multiplexed_sessions(carrier, move |username, request, stream| {
            route(username, request, stream, tcp_port, udp_ports)
        })
        .await
}

async fn serve_packet(tcp_port: u16, udp_ports: [u16; 2]) -> io::Result<()> {
    let listener = UdpSocket::bind(loopback(0)).await?;
    let credentials = SingleSessionListener::new(USERNAME, PASSWORD)?.with_mandatory_hint(true);
    println!("{}", listener.local_addr()?.port());
    credentials
        .serve_packet_sessions(listener, move |_, username, request, stream| {
            route(username, request, stream, tcp_port, udp_ports)
        })
        .await
}

async fn route(
    username: Arc<str>,
    request: SessionRequest,
    mut stream: impl AsyncRead + AsyncWrite + Unpin,
    tcp_port: u16,
    udp_ports: [u16; 2],
) -> io::Result<()> {
    if username.as_ref() != USERNAME {
        return Err(unexpected());
    }
    match request {
        SessionRequest::Connect(ConnectTarget::Socket(addr)) if addr == loopback(tcp_port) => {
            let mut echo = TcpStream::connect(addr).await?;
            copy_bidirectional(&mut stream, &mut echo).await?;
        }
        SessionRequest::AssociateUdp => {
            let udp = UdpSocket::bind(loopback(0)).await?;
            let (mut reader, mut writer) = udp::split(stream);
            let mut reply = vec![0; 65535];
            while let Some((target, bytes)) = reader.receive().await? {
                let ConnectTarget::Socket(target) = target else {
                    return Err(unexpected());
                };
                if !udp_ports.iter().any(|&port| target == loopback(port)) {
                    return Err(unexpected());
                }
                udp.send_to(&bytes, target).await?;
                let (len, source) = udp.recv_from(&mut reply).await?;
                writer
                    .send(&ConnectTarget::Socket(source), &reply[..len])
                    .await?;
            }
        }
        _ => return Err(unexpected()),
    }
    Ok(())
}

async fn client_packet(proxy: u16, tcp_port: u16, udp_ports: [u16; 2]) -> io::Result<()> {
    let carrier = UdpSocket::bind(loopback(0)).await?;
    let credentials = SingleSessionClient::new(USERNAME, PASSWORD)?;
    let (client, driver) = credentials.multiplexed_packets(carrier, loopback(proxy))?;
    exercise(client, driver, tcp_port, udp_ports).await
}

async fn client(proxy: u16, tcp_port: u16, udp_ports: [u16; 2]) -> io::Result<()> {
    let carrier = TcpStream::connect(loopback(proxy)).await?;
    let credentials = SingleSessionClient::new(USERNAME, PASSWORD)?;
    let (client, driver) = credentials.multiplexed(carrier)?;
    exercise(client, driver, tcp_port, udp_ports).await
}

async fn exercise(
    client: MultiplexClient,
    driver: impl Future<Output = io::Result<()>>,
    tcp_port: u16,
    udp_ports: [u16; 2],
) -> io::Result<()> {
    let exercise = async move {
        let tcp_target = ConnectTarget::Socket(loopback(tcp_port));
        let opened = client.connect(&tcp_target).await?;
        let mut tcp = opened.into_stream();
        let mut expected = [0; 10];
        tcp.read_exact(&mut expected).await?;
        if &expected != b"U greeting" {
            return Err(unexpected());
        }

        let association = client.associate_udp_to(loopback(udp_ports[0])).await?;
        let (mut udp_read, mut udp_write) = udp::split(association.into_stream());
        let large = [0xa1, 0, 0xff, 0xb7].repeat(10 * 1024);
        let a = ConnectTarget::Socket(loopback(udp_ports[0]));
        let b = ConnectTarget::Socket(loopback(udp_ports[1]));
        for (target, payload) in [(&a, large.as_slice()), (&b, b""), (&a, b"third")] {
            udp_write.send(target, payload).await?;
            let (source, received) = udp_read.receive().await?.ok_or_else(unexpected)?;
            if &source != target || received != payload {
                return Err(unexpected());
            }
        }
        udp_write.shutdown().await?;
        if udp_read.receive().await?.is_some() {
            return Err(unexpected());
        }
        let packet = b"TCP survives UDP association close";
        tcp.write_all(packet).await?;
        let mut returned = [0; 34];
        tcp.read_exact(&mut returned).await?;
        if &returned != packet {
            return Err(unexpected());
        }
        tcp.shutdown().await?;
        if tcp.read(&mut [0]).await? != 0 {
            return Err(unexpected());
        }
        Ok(())
    };
    tokio::try_join!(exercise, driver)?;
    Ok(())
}

fn unexpected() -> io::Error {
    io::Error::other("unexpected fixture data or route")
}
