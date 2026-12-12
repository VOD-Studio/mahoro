//! Local authorized client for the pinned Go application-session regression.

use std::env;
use std::io;
use std::net::{Ipv4Addr, SocketAddr};
use std::time::Duration;

use mieru_framing_rs::tcp_session::{ConnectTarget, SingleSessionClient};
use tokio::io::{self as async_io, AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::time::timeout;

#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<_> = env::args().collect();
    let [_, mode, carrier_port, target_port] = args.as_slice() else {
        return Err("expected mode, loopback carrier port and loopback target port".into());
    };
    timeout(
        Duration::from_secs(6),
        run(mode, carrier_port.parse()?, target_port.parse()?),
    )
    .await??;
    Ok(())
}

async fn run(mode: &str, carrier_port: u16, target_port: u16) -> io::Result<()> {
    let stream = TcpStream::connect((Ipv4Addr::LOCALHOST, carrier_port)).await?;
    let target = ConnectTarget::Socket(SocketAddr::from((Ipv4Addr::LOCALHOST, target_port)));
    let client = SingleSessionClient::new("loopback-user", b"fixture-password")?;
    let connected = client.connect(stream, &target).await;
    if mode == "refusal" {
        return match connected {
            Err(error)
                if error.kind() == io::ErrorKind::ConnectionRefused
                    && error.to_string() == "server returned socks5 error code 5" =>
            {
                Ok(())
            }
            Err(error) => Err(error),
            Ok(_) => Err(io::Error::other("unexpected successful SOCKS response")),
        };
    }
    let session = connected?;
    let synthetic = ConnectTarget::Socket(SocketAddr::from((Ipv4Addr::UNSPECIFIED, 0)));
    if session.bound_address() != &synthetic {
        return Err(io::Error::other("unexpected SOCKS bound address"));
    }
    let (mut app, local) = async_io::duplex(32 * 1024);
    let test_application = async {
        let mut greeting = [0; 21];
        app.read_exact(&mut greeting).await?;
        if &greeting != b"server-first greeting" {
            return Err(io::Error::other("unexpected server greeting"));
        }
        let payload = b"0123456789abc\x00\xfe\xff".repeat(8192);
        app.write_all(&payload).await?;
        let mut response = vec![0; payload.len()];
        app.read_exact(&mut response).await?;
        if response != payload {
            return Err(io::Error::other("unexpected echo response"));
        }
        if mode == "client-close" {
            app.shutdown().await?;
        }
        if app.read(&mut [0]).await? != 0 {
            return Err(io::Error::other("expected clean application EOF"));
        }
        Ok(())
    };
    tokio::try_join!(session.relay(local), test_application)?;
    Ok(())
}
