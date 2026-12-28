//! Network routing for configured DNS upstream connections.

use std::fmt::Debug;
use std::hash::Hash;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::num::NonZeroUsize;
use std::pin::Pin;
use std::sync::Arc;

use hickory_proto::op::Message;
use hickory_proto::serialize::binary::BinDecodable;
use lru::LruCache;
use parking_lot::Mutex;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

use crate::resolver::DnsError;

pub const RESPECT_RULES_TAG: &str = "RULES";

// The bootstrap resolver outlives runtime nameserver changes. Redirects can
// also introduce arbitrarily many origins even with one configured server.
pub(crate) const MAX_POOLED_CLIENTS: NonZeroUsize = NonZeroUsize::new(32).unwrap();

#[derive(Debug)]
pub(crate) struct ClientPool<K: Eq + Hash, V>(Mutex<Option<LruCache<K, Arc<V>>>>);

impl<K: Eq + Hash, V> Default for ClientPool<K, V> {
    fn default() -> Self {
        Self(Mutex::new(None))
    }
}

impl<K: Eq + Hash, V> ClientPool<K, V> {
    pub(crate) fn reset(&self) {
        let clients = self.0.lock().take();
        drop(clients);
    }

    pub(crate) fn client(
        &self,
        key: K,
        create: impl FnOnce(&K) -> Result<V, DnsError>,
    ) -> Result<Arc<V>, DnsError> {
        let mut guard = self.0.lock();
        let clients = guard.get_or_insert_with(|| LruCache::new(MAX_POOLED_CLIENTS));
        if let Some(client) = clients.get(&key) {
            return Ok(client.clone());
        }
        let client = Arc::new(create(&key)?);
        // Active exchanges retain their own reference. Never tear down a
        // transport or abort its drivers under the registry lock.
        let evicted = clients.push(key, client.clone());
        drop(guard);
        drop(evicted);
        Ok(client)
    }
}

pub trait DnsStream: AsyncRead + AsyncWrite + Send + Unpin {}

impl<T: AsyncRead + AsyncWrite + Send + Unpin> DnsStream for T {}

/// A single length-prefixed DNS request over an established stream.
#[derive(Clone, Copy)]
pub struct FramedDnsQuery<'a> {
    wire: &'a [u8],
    size: [u8; 2],
}

impl<'a> FramedDnsQuery<'a> {
    pub fn new(wire: &'a [u8]) -> Result<Self, DnsError> {
        let size = u16::try_from(wire.len())
            .map_err(|_| DnsError::Proto("DNS query exceeds 65535 bytes".into()))?;
        Ok(Self {
            wire,
            size: size.to_be_bytes(),
        })
    }

    pub async fn exchange(
        self,
        stream: &mut (impl DnsStream + ?Sized),
    ) -> Result<Message, DnsError> {
        stream.write_all(&self.size).await?;
        stream.write_all(self.wire).await?;
        stream.flush().await?;
        let mut size = [0; 2];
        stream.read_exact(&mut size).await?;
        let mut response = vec![0; usize::from(u16::from_be_bytes(size))];
        stream.read_exact(&mut response).await?;
        Message::from_bytes(&response).map_err(|error| DnsError::Proto(error.to_string()))
    }
}

pub type DnsIo<'a, T> = Pin<Box<dyn Future<Output = io::Result<T>> + Send + 'a>>;

pub use mahoro_net::datagram_queue::ConnectedDatagram as DnsDatagram;

/// Routes a DNS query through the configured outbound rules, proxy, or interface.
pub trait UpstreamRouter: Debug + Send + Sync {
    fn exchange_easytier<'a>(&'a self, name: &'a str, _request: &'a Message) -> DnsIo<'a, Message> {
        Box::pin(async move {
            Err(io::Error::other(format!(
                "proxy {name:?} does not provide EasyTier DNS"
            )))
        })
    }

    fn exchange_tailscale<'a>(
        &'a self,
        name: &'a str,
        _request: &'a Message,
    ) -> DnsIo<'a, Message> {
        Box::pin(async move {
            Err(io::Error::other(format!(
                "proxy {name:?} does not provide Tailscale DNS"
            )))
        })
    }

    fn connect<'a>(
        &'a self,
        route: &'a str,
        host: &'a str,
        port: u16,
        ip: Option<IpAddr>,
    ) -> DnsIo<'a, Box<dyn DnsStream>>;

    fn connect_datagram<'a>(
        &'a self,
        _route: &'a str,
        _host: &'a str,
        _addr: SocketAddr,
    ) -> DnsIo<'a, Box<dyn DnsDatagram>> {
        Box::pin(async {
            Err(io::Error::other(
                "UDP routes do not provide a reusable socket",
            ))
        })
    }

    fn exchange_datagram<'a>(
        &'a self,
        route: &'a str,
        host: &'a str,
        addr: SocketAddr,
        query: &'a [u8],
    ) -> DnsIo<'a, Vec<u8>> {
        Box::pin(async move {
            let socket = self.connect_datagram(route, host, addr).await?;
            socket.send(query).await?;
            let mut reply = vec![0; 4096];
            let size = socket.recv(&mut reply).await?;
            reply.truncate(size);
            Ok(reply)
        })
    }
}
