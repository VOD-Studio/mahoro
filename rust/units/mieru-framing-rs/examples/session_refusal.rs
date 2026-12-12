//! Local fixture listener for testing a refused route alongside active sessions.

use std::env;
use std::io;
use std::net::Ipv4Addr;
use std::sync::Arc;
use std::time::Duration;

use mieru_framing_rs::tcp_session::{ConnectTarget, SingleSessionListener};
use tokio::net::{TcpListener, TcpStream};
use tokio::task::JoinSet;
use tokio::time::timeout;

const REFUSED: &str = "fixture route refused";

#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<_> = env::args().collect();
    let [_, first, second, blocked] = args.as_slice() else {
        return Err("expected three loopback ports".into());
    };
    let [first, second, blocked] = [first.parse()?, second.parse()?, blocked.parse()?];
    let listener = Arc::new(SingleSessionListener::from_accounts([
        ("parallel-first", b"first-fixture-password".as_slice()),
        ("parallel-second", b"second-fixture-password".as_slice()),
    ])?);
    let socket = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
    println!("{}", socket.local_addr()?.port());
    timeout(Duration::from_secs(12), async {
        let mut sessions = JoinSet::new();
        for _ in 0..4 {
            let (carrier, _) = socket.accept().await?;
            let listener = Arc::clone(&listener);
            sessions.spawn(async move {
                let session = listener.accept(carrier).await?;
                let ConnectTarget::Socket(target) = *session.target() else {
                    return Err(io::Error::other("expected loopback socket"));
                };
                let port = target.port();
                let valid = match session.username() {
                    "parallel-first" => port == first,
                    "parallel-second" => port == second || port == blocked,
                    _ => false,
                };
                if !valid || !target.ip().is_loopback() {
                    return Err(io::Error::other("wrong authenticated account or target"));
                }
                let refused = port == blocked;
                let result = session
                    .relay(|_| async move {
                        if refused {
                            return Err(io::Error::new(io::ErrorKind::ConnectionRefused, REFUSED));
                        }
                        TcpStream::connect(target).await
                    })
                    .await;
                match (refused, result) {
                    (true, Err(error))
                        if error.kind() == io::ErrorKind::ConnectionRefused
                            && error.to_string() == REFUSED =>
                    {
                        Ok(())
                    }
                    (true, _) => Err(io::Error::other("original route refusal was not returned")),
                    (false, result) => result,
                }
            });
        }
        while let Some(result) = sessions.join_next().await {
            result.map_err(io::Error::other)??;
        }
        Ok::<_, io::Error>(())
    })
    .await??;
    Ok(())
}
