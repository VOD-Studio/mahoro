use std::io;
use std::net::SocketAddr;
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use http::header::HeaderValue;
use quinn_jls::{Connection, Endpoint};
use rand::{
    RngExt,
    distr::{Alphanumeric, SampleString},
};
use tokio::task::JoinSet;
use tokio::time::timeout;

use super::datagrams::{Association, Datagrams};
use super::http3::Http3Connection;
use super::tcp::Stream;

const AUTH_TIMEOUT: Duration = Duration::from_secs(10);

/// Capabilities advertised by the server after authentication.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Authentication {
    pub udp_enabled: bool,
    pub receive_bps: u64,
    pub receive_auto: bool,
}

/// A Hysteria 2 client session sharing one QUIC connection for all streams.
pub struct Session {
    _endpoint: Endpoint,
    pub(super) connection: Connection,
    _driver: JoinSet<()>,
    authentication: Authentication,
    datagrams: OnceLock<Arc<Datagrams>>,
}

impl Session {
    /// Authenticate an established QUIC connection using HTTP/3.
    pub async fn authenticate(
        endpoint: Endpoint,
        connection: Connection,
        password: &str,
        receive_bps: u64,
    ) -> io::Result<Arc<Self>> {
        Self::authenticate_with_timeout(endpoint, connection, password, receive_bps, AUTH_TIMEOUT)
            .await
    }

    /// Authenticate with the caller's deadline for the HTTP/3 exchange.
    pub async fn authenticate_with_timeout(
        endpoint: Endpoint,
        connection: Connection,
        password: &str,
        receive_bps: u64,
        deadline: Duration,
    ) -> io::Result<Arc<Self>> {
        let (driver, authentication) =
            match timeout(deadline, authenticate(&connection, password, receive_bps)).await {
                Ok(Ok(result)) => result,
                Ok(Err(error)) => {
                    connection.close(0u32.into(), b"");
                    return Err(error);
                }
                Err(error) => {
                    connection.close(0u32.into(), b"");
                    return Err(error.into());
                }
            };
        Ok(Arc::new(Self {
            _endpoint: endpoint,
            connection,
            _driver: driver,
            authentication,
            datagrams: OnceLock::new(),
        }))
    }

    #[must_use]
    pub fn authentication(&self) -> Authentication {
        self.authentication
    }

    #[must_use]
    pub fn remote_addr(&self) -> SocketAddr {
        self.connection.remote_address()
    }

    #[must_use]
    pub fn is_closed(&self) -> bool {
        self.connection.close_reason().is_some()
    }

    pub async fn connect(self: &Arc<Self>, target: &str) -> io::Result<Stream> {
        let mut stream = self.open_tcp(target).await?;
        stream.await_response().await?;
        Ok(stream)
    }

    /// Open a stream that can forward client bytes before the proxy acknowledges the target.
    pub async fn open_tcp(self: &Arc<Self>, target: &str) -> io::Result<Stream> {
        let request = super::tcp::request(target)?;
        let (send, receive) = self.connection.open_bi().await.map_err(io::Error::other)?;
        Stream::open(self.clone(), send, receive, &request).await
    }

    pub fn associate(self: &Arc<Self>, udp_mtu: usize) -> io::Result<Association> {
        if !self.authentication.udp_enabled || self.connection.max_datagram_size().is_none() {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "Hysteria 2 UDP disabled by peer",
            ));
        }
        self.datagrams
            .get_or_init(|| Datagrams::new(&self.connection))
            .register(self, udp_mtu)
    }
}

impl Drop for Session {
    fn drop(&mut self) {
        self.connection.close(0u32.into(), b"");
    }
}

async fn authenticate(
    connection: &Connection,
    password: &str,
    receive_bps: u64,
) -> io::Result<(JoinSet<()>, Authentication)> {
    let mut password = HeaderValue::from_bytes(password.as_bytes())
        .map_err(|error| io::Error::new(io::ErrorKind::InvalidInput, error))?;
    password.set_sensitive(true);
    let request = http::Request::post("https://hysteria/auth")
        .header("hysteria-auth", password)
        .header("hysteria-cc-rx", receive_bps)
        .header("hysteria-padding", padding(256..2048))
        .body(())
        .map_err(io::Error::other)?;
    let (mut connection, mut sender) = h3::client::new(Http3Connection::new(connection.clone()))
        .await
        .map_err(io::Error::other)?;
    let response = tokio::select! {
        error = connection.wait_idle() => return Err(io::Error::other(error)),
        result = async {
            let mut stream = sender.send_request(request).await?;
            stream.finish().await?;
            let response = stream.recv_response().await?;
            stream.stop_sending(h3::error::Code::H3_REQUEST_CANCELLED);
            Ok::<_, h3::error::StreamError>(response)
        } => result.map_err(io::Error::other)?,
    };
    if response.status().as_u16() != 233 {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!(
                "Hysteria 2 authentication failed with HTTP status {}",
                response.status().as_u16()
            ),
        ));
    }
    let udp_enabled = response.headers().get("hysteria-udp").is_some_and(|value| {
        matches!(
            value.as_bytes(),
            b"1" | b"t" | b"T" | b"true" | b"TRUE" | b"True"
        )
    });
    let rate = response
        .headers()
        .get("hysteria-cc-rx")
        .and_then(|value| value.to_str().ok())
        .unwrap_or_default();
    let authentication = Authentication {
        udp_enabled,
        receive_bps: rate.parse().unwrap_or_default(),
        receive_auto: rate == "auto",
    };
    let mut driver = JoinSet::new();
    driver.spawn(async move {
        // Dropping the last HTTP/3 sender would also close the shared QUIC connection.
        let _sender = sender;
        connection.wait_idle().await;
    });
    Ok((driver, authentication))
}

pub(super) fn padding(range: std::ops::Range<usize>) -> String {
    let mut rng = rand::rng();
    let len = rng.random_range(range);
    Alphanumeric.sample_string(&mut rng, len)
}

#[cfg(test)]
mod tests {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    use crate::hysteria::test_peer::GoPeer;

    use super::*;

    #[tokio::test]
    #[ignore = "requires the pinned Go Hysteria peer executable in MAHORO_HYSTERIA_UDP_PEER"]
    async fn authenticates_and_tunnels_tcp_with_pinned_hysteria2_service() {
        for (bind, mode, scenario, expected) in [
            (
                "127.0.0.1:0",
                "plain",
                "hysteria2",
                Authentication {
                    udp_enabled: true,
                    receive_bps: 64_000_000,
                    receive_auto: false,
                },
            ),
            (
                "[::1]:0",
                "salamander",
                "hysteria2-auto",
                Authentication {
                    udp_enabled: false,
                    receive_bps: 0,
                    receive_auto: true,
                },
            ),
        ] {
            let peer = GoPeer::start(bind, mode, scenario);
            timeout(Duration::from_secs(8), async {
                let (endpoint, connection) = peer.connect(bind, mode).await;
                let session =
                    Session::authenticate(endpoint, connection, "fixture-password", 112_000_000)
                        .await
                        .unwrap();
                assert_eq!(session.authentication(), expected);
                assert_eq!(session.remote_addr(), peer.address);
                if !expected.udp_enabled {
                    let Err(error) = session.associate(0) else {
                        panic!("server disabled UDP but association was created");
                    };
                    assert_eq!(error.kind(), io::ErrorKind::Unsupported);
                }

                let (one, two, rejected) = tokio::join!(
                    tcp_echo(&session, "example.test:443"),
                    tcp_echo(&session, "[2001:db8::1]:8443"),
                    session.connect("reject.invalid:443"),
                );
                one.unwrap();
                two.unwrap();
                let Err(rejected) = rejected else {
                    panic!("pinned Go service accepted rejected destination");
                };
                assert_eq!(rejected.kind(), io::ErrorKind::ConnectionRefused);
                assert_eq!(rejected.to_string(), "fixture rejected destination");
                assert!(!session.is_closed());

                let (endpoint, connection) = peer.connect(bind, mode).await;
                let Err(error) =
                    Session::authenticate(endpoint, connection, "bad-password", 112_000_000).await
                else {
                    panic!("pinned Go service accepted invalid credentials");
                };
                assert_eq!(error.kind(), io::ErrorKind::PermissionDenied);
                assert!(error.to_string().ends_with("404"));
                eprintln!("{bind}: Hysteria 2 {mode} authentication, TCP and rejection passed");
            })
            .await
            .unwrap();
        }
    }

    async fn tcp_echo(session: &Arc<Session>, target: &str) -> io::Result<()> {
        let mut stream = session.connect(target).await?;
        let greeting = format!("{target}\n");
        let mut received = vec![0; greeting.len()];
        stream.read_exact(&mut received).await?;
        assert_eq!(received, greeting.as_bytes());

        let payload: Vec<_> = (0..128 * 1024).map(|index| index as u8).collect();
        let (mut receive, mut send) = tokio::io::split(stream);
        let mut echoed = Vec::new();
        tokio::try_join!(
            async {
                send.write_all(&payload).await?;
                send.shutdown().await
            },
            receive.read_to_end(&mut echoed),
        )?;
        assert_eq!(echoed, payload);
        Ok(())
    }
}
