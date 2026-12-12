//! TrustTunnel CONNECT streams over HTTP.

mod client_h3;
mod datagrams;
mod health;
mod http1;
mod icmp;
pub mod quic;
pub mod server;

use std::future::Future;
use std::io;
use std::net::IpAddr;
use std::time::Duration;

use base64::{Engine, engine::general_purpose::STANDARD};
use http::header::{PROXY_AUTHORIZATION, USER_AGENT};
use http::uri::Authority;
use http::{HeaderValue, Method, Request, StatusCode, Uri, Version};
use tokio::io::{AsyncRead, AsyncWrite};

use crate::h2stream::{Http2Stream, pool::H2Pool};
use crate::socks5::SocksAddr;
use crate::stream_limits::StreamLimits;
use health::Pools;

pub use datagrams::{Datagrams, InboundPackets, write_packet_reply};
pub use health::{ClientStream, HealthConnector};
pub use icmp::{IcmpStream, PingReply, PingRequest};

pub struct Client {
    authorization: HeaderValue,
    pools: Pools<H2Pool>,
}

impl Client {
    pub fn new(
        username: &[u8],
        password: &[u8],
        max_connections: i64,
        min_streams: i64,
        max_streams: i64,
        health_check: bool,
    ) -> Self {
        let limits = client_limits(max_connections, min_streams, max_streams);
        Self {
            authorization: authorization(username, password),
            pools: Pools::new(limits, health_check, |limits, logical_client| {
                H2Pool::new(
                    limits,
                    Duration::ZERO,
                    h2::client::Builder::new(),
                    logical_client,
                )
                .with_idle_timeout(Duration::from_secs(30))
            }),
        }
    }

    pub async fn dial<IO, Dial, Connect>(
        &self,
        destination: &SocksAddr,
        dial: Dial,
        health_dial: impl FnOnce() -> HealthConnector<(IO, Option<IpAddr>)>,
    ) -> io::Result<(ClientStream<Http2Stream>, Option<IpAddr>)>
    where
        IO: AsyncRead + AsyncWrite + Unpin + Send + 'static,
        Dial: Fn() -> Connect,
        Connect: Future<Output = io::Result<(IO, Option<IpAddr>)>>,
    {
        self.open(Destination::Tcp(destination), dial, health_dial)
            .await
    }

    pub async fn listen_packets<IO, Dial, Connect>(
        &self,
        dial: Dial,
        health_dial: impl FnOnce() -> HealthConnector<(IO, Option<IpAddr>)>,
    ) -> io::Result<(Datagrams<ClientStream<Http2Stream>>, Option<IpAddr>)>
    where
        IO: AsyncRead + AsyncWrite + Unpin + Send + 'static,
        Dial: Fn() -> Connect,
        Connect: Future<Output = io::Result<(IO, Option<IpAddr>)>>,
    {
        let (stream, peer) = self.open(Destination::Udp, dial, health_dial).await?;
        Ok((Datagrams::new(stream), peer))
    }

    pub async fn listen_icmp<IO, Dial, Connect>(
        &self,
        dial: Dial,
        health_dial: impl FnOnce() -> HealthConnector<(IO, Option<IpAddr>)>,
    ) -> io::Result<(IcmpStream<ClientStream<Http2Stream>>, Option<IpAddr>)>
    where
        IO: AsyncRead + AsyncWrite + Unpin + Send + 'static,
        Dial: Fn() -> Connect,
        Connect: Future<Output = io::Result<(IO, Option<IpAddr>)>>,
    {
        let (stream, peer) = self.open(Destination::Icmp, dial, health_dial).await?;
        Ok((IcmpStream::new(stream), peer))
    }

    async fn open<IO, Dial, Connect>(
        &self,
        destination: Destination<'_>,
        dial: Dial,
        health_dial: impl FnOnce() -> HealthConnector<(IO, Option<IpAddr>)>,
    ) -> io::Result<(ClientStream<Http2Stream>, Option<IpAddr>)>
    where
        IO: AsyncRead + AsyncWrite + Unpin + Send + 'static,
        Dial: Fn() -> Connect,
        Connect: Future<Output = io::Result<(IO, Option<IpAddr>)>>,
    {
        let request = connect_request(destination, &self.authorization, Version::HTTP_2)?;
        let auth = self.authorization.clone();
        let (pool, health) = self.pools.reserve(health_dial, move |pool, dial| {
            let auth = auth.clone();
            async move { check_http2(&pool, &auth, || dial()).await }
        });
        let stream = pool.open(request, dial, false).await?;
        let peer = stream.lease.peer();
        let stream = if let Some(lease) = &health {
            let timer = lease.timer.clone();
            Http2Stream::from_pending_with_observer(stream, move |status| {
                if status == StatusCode::OK {
                    timer.reset();
                }
            })
        } else {
            Http2Stream::from_pending(stream, None)
        };
        Ok((ClientStream::new(stream, health), peer))
    }
}

async fn check_http2<IO, Connect>(
    pool: &H2Pool,
    auth: &HeaderValue,
    dial: impl Fn() -> Connect,
) -> io::Result<()>
where
    IO: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    Connect: Future<Output = io::Result<(IO, Option<IpAddr>)>>,
{
    let request = connect_request(Destination::Health, auth, Version::HTTP_2)?;
    let mut stream = pool.open(request, dial, false).await?;
    stream
        .send
        .send_data(bytes::Bytes::new(), true)
        .map_err(io::Error::other)?;
    let response = stream.response.await.map_err(io::Error::other)?;
    health_status(response.status())
}

fn health_status(status: StatusCode) -> io::Result<()> {
    if status == StatusCode::OK {
        Ok(())
    } else {
        Err(io::Error::other(format!(
            "unexpected status code: {}",
            status.as_u16()
        )))
    }
}

fn client_limits(max_connections: i64, min_streams: i64, max_streams: i64) -> StreamLimits {
    if (max_connections, min_streams, max_streams) == (0, 0, 0) {
        return StreamLimits {
            max_connections: 8,
            min_streams: 5,
            max_streams: 0,
        };
    }
    StreamLimits {
        max_connections,
        min_streams,
        max_streams,
    }
}

fn authorization(username: &[u8], password: &[u8]) -> HeaderValue {
    let credentials = [username, b":", password].concat();
    let mut authorization =
        HeaderValue::from_str(&format!("Basic {}", STANDARD.encode(credentials)))
            .expect("Base64 credentials form a valid header");
    authorization.set_sensitive(true);
    authorization
}

enum Destination<'a> {
    Tcp(&'a SocksAddr),
    Udp,
    Icmp,
    Health,
}

fn connect_request(
    destination: Destination<'_>,
    authorization: &HeaderValue,
    version: Version,
) -> io::Result<Request<()>> {
    let os = match std::env::consts::OS {
        "macos" => "darwin",
        os => os,
    };
    let (authority, user_agent) = match destination {
        Destination::Tcp(destination) => (
            destination
                .to_string()
                .parse::<Authority>()
                .map_err(io::Error::other)?,
            format!("{os} mihomo/{}", env!("CARGO_PKG_VERSION")),
        ),
        Destination::Udp => (Authority::from_static("_udp2"), format!("{os} _udp2")),
        Destination::Icmp => (Authority::from_static("_icmp"), format!("{os} _icmp")),
        Destination::Health => (Authority::from_static("_check"), os.to_owned()),
    };
    Request::builder()
        .method(Method::CONNECT)
        .version(version)
        .uri(Uri::from(authority))
        .header(PROXY_AUTHORIZATION, authorization.clone())
        .header(USER_AGENT, user_agent)
        .body(())
        .map_err(io::Error::other)
}
