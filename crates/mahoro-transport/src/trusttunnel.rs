//! TrustTunnel CONNECT streams over HTTP.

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
        let credentials = [username, b":", password].concat();
        let mut authorization =
            HeaderValue::from_str(&format!("Basic {}", STANDARD.encode(credentials)))
                .expect("Base64 credentials form a valid header");
        authorization.set_sensitive(true);
        let limits = if (max_connections, min_streams, max_streams) == (0, 0, 0) {
            StreamLimits {
                max_connections: 8,
                min_streams: 5,
                max_streams: 0,
            }
        } else {
            StreamLimits {
                max_connections,
                min_streams,
                max_streams,
            }
        };
        Self {
            authorization,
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
        let authority = destination
            .to_string()
            .parse::<Authority>()
            .map_err(io::Error::other)?;
        let user_agent = format!(
            "{} mihomo/{}",
            std::env::consts::OS,
            env!("CARGO_PKG_VERSION")
        );
        self.open(authority, &user_agent, dial).await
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
        let authority = Authority::from_static("_udp2");
        let user_agent = format!("{} _udp2", std::env::consts::OS);
        let (stream, peer) = self.open(authority, &user_agent, dial).await?;
        Ok((Datagrams::new(stream), peer))
    }

    async fn open<IO, Dial, Connect>(
        &self,
        authority: Authority,
        user_agent: &str,
        dial: Dial,
    ) -> io::Result<(Http2Stream, Option<IpAddr>)>
    where
        IO: AsyncRead + AsyncWrite + Unpin + Send + 'static,
        Dial: Fn() -> Connect,
        Connect: Future<Output = io::Result<(IO, Option<IpAddr>)>>,
    {
        let request = Request::builder()
            .method(Method::CONNECT)
            .version(Version::HTTP_2)
            .uri(Uri::from(authority))
            .header(PROXY_AUTHORIZATION, self.authorization.clone())
            .header(USER_AGENT, user_agent)
            .body(())
            .map_err(io::Error::other)?;
        let stream = self.pool.open(request, dial, false).await?;
        let peer = stream.lease.peer();
        Ok((Http2Stream::from_pending(stream, None), peer))
    }
}
