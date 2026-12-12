//! Local authorized peer for the pinned Go application-session regression.

use std::env;
use std::io;
use std::net::{Ipv4Addr, SocketAddr};
use std::time::Duration;

use mieru_framing_rs::tcp_session::{ConnectTarget, SingleSessionListener};
use tokio::net::{TcpListener, TcpStream};
use tokio::time::timeout;

const ACCOUNTS: [(&str, &[u8]); 2] = [
    ("loopback-user", b"fixture-password"),
    ("second-loopback-user", b"fixture-second-password"),
];

#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let ports: Vec<u16> = env::args()
        .skip(1)
        .map(|arg| arg.parse())
        .collect::<Result<_, _>>()?;
    if ports.is_empty() || ports.len() > ACCOUNTS.len() {
        return Err("expected one or two loopback echo ports".into());
    }
    let accounts = &ACCOUNTS[..ports.len()];
    let listener = SingleSessionListener::from_accounts(accounts.iter().copied())?;
    let socket = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
    println!("{}", socket.local_addr()?.port());
    for _ in 0..2 {
        timeout(Duration::from_secs(6), async {
            let (carrier, _) = socket.accept().await?;
            let session = listener.accept(carrier).await?;
            let index = accounts
                .iter()
                .position(|(username, _)| *username == session.username())
                .ok_or_else(|| io::Error::other("unexpected authenticated user"))?;
            let target = SocketAddr::from((Ipv4Addr::LOCALHOST, ports[index]));
            if session.target() != &ConnectTarget::Socket(target) {
                return Err(io::Error::other("unexpected authenticated CONNECT"));
            }
            session.relay(|_| TcpStream::connect(target)).await?;
            println!(
                "authenticated {} loopback session closed",
                accounts[index].0
            );
            Ok(())
        })
        .await??;
    }
    Ok(())
}
