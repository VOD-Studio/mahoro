//! Local authorized peer for the pinned Go application-session regression.

use std::env;
use std::io;
use std::net::{Ipv4Addr, SocketAddr};
use std::time::Duration;

use mieru_framing_rs::tcp_session::{ConnectTarget, SingleSessionListener};
use tokio::net::{TcpListener, TcpStream};
use tokio::time::timeout;

#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let port: u16 = env::args()
        .nth(1)
        .ok_or("expected loopback echo port")?
        .parse()?;
    let target = SocketAddr::from((Ipv4Addr::LOCALHOST, port));
    let listener = SingleSessionListener::new("loopback-user", b"fixture-password")?;
    let socket = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
    println!("{}", socket.local_addr()?.port());
    for _ in 0..2 {
        timeout(Duration::from_secs(6), async {
            let (carrier, _) = socket.accept().await?;
            let session = listener.accept(carrier).await?;
            if session.username() != "loopback-user"
                || session.target() != &ConnectTarget::Socket(target)
            {
                return Err(io::Error::other("unexpected authenticated CONNECT"));
            }
            session.relay(|_| TcpStream::connect(target)).await?;
            println!("authenticated loopback session closed");
            Ok(())
        })
        .await??;
    }
    Ok(())
}
