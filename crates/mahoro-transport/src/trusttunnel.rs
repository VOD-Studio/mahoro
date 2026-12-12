//! TrustTunnel CONNECT streams over HTTP.

mod client_h3;
mod datagrams;
mod http1;
pub mod quic;
pub mod server;

use std::future::Future;
use std::io;
use std::net::IpAddr;
use std::time::Duration;

use base64::{Engine, engine::general_purpose::STANDARD};
use http::header::{PROXY_AUTHORIZATION, USER_AGENT};
use http::uri::Authority;
use http::{HeaderValue, Method, Request, Uri, Version};
use tokio::io::{AsyncRead, AsyncWrite};

use crate::h2stream::{Http2Stream, pool::H2Pool};
use crate::socks5::SocksAddr;
use crate::stream_limits::StreamLimits;

pub use datagrams::{Datagrams, InboundPackets, write_packet_reply};

pub struct Client {
    authorization: HeaderValue,
    pool: H2Pool,
}

impl Client {
    pub fn new(
        username: &[u8],
        password: &[u8],
        max_connections: i64,
        min_streams: i64,
        max_streams: i64,
    ) -> Self {
        let limits = client_limits(max_connections, min_streams, max_streams);
        Self {
            authorization: authorization(username, password),
            pool: H2Pool::new(limits, Duration::ZERO, h2::client::Builder::new(), false)
                .with_idle_timeout(Duration::from_secs(30)),
        }
    }

    pub async fn dial<IO, Dial, Connect>(
        &self,
        destination: &SocksAddr,
        dial: Dial,
    ) -> io::Result<(Http2Stream, Option<IpAddr>)>
    where
        IO: AsyncRead + AsyncWrite + Unpin + Send + 'static,
        Dial: Fn() -> Connect,
        Connect: Future<Output = io::Result<(IO, Option<IpAddr>)>>,
    {
        self.open(Destination::Tcp(destination), dial).await
    }

    pub async fn listen_packets<IO, Dial, Connect>(
        &self,
        dial: Dial,
    ) -> io::Result<(Datagrams, Option<IpAddr>)>
    where
        IO: AsyncRead + AsyncWrite + Unpin + Send + 'static,
        Dial: Fn() -> Connect,
        Connect: Future<Output = io::Result<(IO, Option<IpAddr>)>>,
    {
        let (stream, peer) = self.open(Destination::Udp, dial).await?;
        Ok((Datagrams::new(stream), peer))
    }

    async fn open<IO, Dial, Connect>(
        &self,
        destination: Destination<'_>,
        dial: Dial,
    ) -> io::Result<(Http2Stream, Option<IpAddr>)>
    where
        IO: AsyncRead + AsyncWrite + Unpin + Send + 'static,
        Dial: Fn() -> Connect,
        Connect: Future<Output = io::Result<(IO, Option<IpAddr>)>>,
    {
        let request = connect_request(destination, &self.authorization, Version::HTTP_2)?;
        let stream = self.pool.open(request, dial, false).await?;
        let peer = stream.lease.peer();
        Ok((Http2Stream::from_pending(stream, None), peer))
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
}

fn connect_request(
    destination: Destination<'_>,
    authorization: &HeaderValue,
    version: Version,
) -> io::Result<Request<()>> {
    let os = std::env::consts::OS;
    let (authority, user_agent) = match destination {
        Destination::Tcp(destination) => (
            destination
                .to_string()
                .parse::<Authority>()
                .map_err(io::Error::other)?,
            format!("{os} mihomo/{}", env!("CARGO_PKG_VERSION")),
        ),
        Destination::Udp => (Authority::from_static("_udp2"), format!("{os} _udp2")),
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
