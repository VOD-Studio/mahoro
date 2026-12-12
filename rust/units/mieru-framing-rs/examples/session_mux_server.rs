//! One loopback-only multiplexed carrier for the pinned Go fixture.

use std::env;
use std::io;
use std::net::{IpAddr, Ipv4Addr};
use std::time::Duration;

use mieru_framing_rs::tcp_session::{ConnectTarget, SingleSessionListener};
use tokio::net::{TcpListener, TcpStream};
use tokio::time::timeout;

#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let ports: Vec<u16> = env::args()
        .skip(1)
        .map(|arg| arg.parse())
        .collect::<Result<_, _>>()?;
    let ports: [u16; 3] = ports
        .try_into()
        .map_err(|_| "expected three loopback ports")?;
    let listener = SingleSessionListener::new("mux-fixture", b"fixture-password")?;
    let socket = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
    println!("{}", socket.local_addr()?.port());
    timeout(Duration::from_secs(14), async {
        let (carrier, _) = socket.accept().await?;
        listener
            .serve_multiplexed(carrier, move |username, target| async move {
                if username.as_ref() == "mux-fixture"
                    && let ConnectTarget::Socket(addr) = target
                    && addr.ip() == IpAddr::V4(Ipv4Addr::LOCALHOST)
                    && ports.contains(&addr.port())
                {
                    return TcpStream::connect(addr).await;
                }
                Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "unexpected fixture route",
                ))
            })
            .await
    })
    .await??;
    Ok(())
}
