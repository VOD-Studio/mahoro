//! One loopback-only multiplexed client for the pinned Go fixture.

use std::env;
use std::io;
use std::net::{Ipv4Addr, SocketAddr};
use std::time::Duration;

use mieru_framing_rs::tcp_session::{ConnectTarget, MultiplexClient, SingleSessionClient};
use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream};
use tokio::net::TcpStream;
use tokio::time::timeout;

#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let ports: Vec<u16> = env::args()
        .skip(1)
        .map(|arg| arg.parse())
        .collect::<Result<_, _>>()?;
    let ports: [u16; 4] = ports
        .try_into()
        .map_err(|_| "expected a carrier port and three echo ports")?;
    timeout(Duration::from_secs(14), exercise(ports)).await??;
    Ok(())
}

async fn exercise([carrier, a, b, c]: [u16; 4]) -> io::Result<()> {
    let socket = TcpStream::connect((Ipv4Addr::LOCALHOST, carrier)).await?;
    let account = SingleSessionClient::new("mux-fixture", b"fixture-password")?;
    let (client, driver) = account.multiplexed(socket)?;
    let sessions = async {
        let (mut a, mut b) =
            tokio::try_join!(connect(&client, a, b"A"), connect(&client, b, b"B"))?;
        tokio::try_join!(echo(&mut a, 0xa1), echo(&mut b, 0xb1))?;
        echo(&mut a, 0xa2).await?;
        a.shutdown().await?;
        expect_eof(&mut a).await?;
        echo(&mut b, 0xb2).await?;
        let mut c = connect(&client, c, b"C").await?;
        echo(&mut c, 0xc1).await?;
        expect_eof(&mut c).await?;
        echo(&mut b, 0xb3).await?;
        b.shutdown().await?;
        expect_eof(&mut b).await?;
        drop(client);
        Ok(())
    };
    tokio::try_join!(sessions, driver)?;
    Ok(())
}

async fn connect(client: &MultiplexClient, port: u16, name: &[u8]) -> io::Result<DuplexStream> {
    let target = ConnectTarget::Socket(SocketAddr::from((Ipv4Addr::LOCALHOST, port)));
    let session = client.connect(&target).await?;
    let bound = ConnectTarget::Socket(SocketAddr::from((Ipv4Addr::UNSPECIFIED, 0)));
    if session.bound_address() != &bound {
        return Err(io::Error::other("unexpected SOCKS bound address"));
    }
    let mut stream = session.into_stream();
    let mut greeting = [0; 10];
    stream.read_exact(&mut greeting).await?;
    if &greeting[..1] != name || &greeting[1..] != b" greeting" {
        return Err(io::Error::other("unexpected echo route greeting"));
    }
    Ok(stream)
}

async fn echo(stream: &mut DuplexStream, marker: u8) -> io::Result<()> {
    let payload = [marker, 0, 0xff, 0xb7].repeat(32 * 1024);
    stream.write_all(&payload).await?;
    let mut response = vec![0; payload.len()];
    stream.read_exact(&mut response).await?;
    if response == payload {
        Ok(())
    } else {
        Err(io::Error::other("echo differed"))
    }
}

async fn expect_eof(stream: &mut DuplexStream) -> io::Result<()> {
    if stream.read(&mut [0]).await? == 0 {
        Ok(())
    } else {
        Err(io::Error::other("expected logical EOF"))
    }
}
