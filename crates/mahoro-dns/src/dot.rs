//! DNS-over-TLS with a bounded pool of idle streams per upstream.

use std::collections::{HashMap, VecDeque, hash_map::Entry};
use std::fmt;
use std::future::Future;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use hickory_proto::op::Message;
use mahoro_tls::client::{TlsClient, TlsClientOptions};

use crate::quic_socket::TlsUpstream;
use crate::resolver::DnsError;
use crate::upstream::{DnsStream, FramedDnsQuery};

const MAX_IDLE_CONNECTIONS: usize = 8;

#[derive(Default)]
pub(crate) struct DotPool(Mutex<HashMap<TlsUpstream, Arc<DotClient>>>);

impl fmt::Debug for DotPool {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DotPool").finish_non_exhaustive()
    }
}

impl DotPool {
    pub(crate) fn reset(&self) {
        let clients = std::mem::take(&mut *self.0.lock().expect("DoT client pool mutex poisoned"));
        drop(clients);
    }

    pub async fn exchange<F>(
        &self,
        target: TlsUpstream,
        tls: &TlsClientOptions,
        timeout: Duration,
        reuse: bool,
        wire: &[u8],
        open: impl FnOnce() -> F,
    ) -> Result<Message, DnsError>
    where
        F: Future<Output = Result<Box<dyn DnsStream>, DnsError>>,
    {
        let Some(id) = wire.first_chunk::<2>().copied().map(u16::from_be_bytes) else {
            return Err(DnsError::Proto("missing DoT transaction ID".into()));
        };
        let query = FramedDnsQuery::new(wire)?;
        let client = self.client(target, tls)?;
        tokio::time::timeout(timeout, client.exchange(query, id, reuse, open))
            .await
            .map_err(|_| {
                DnsError::ResolveFailed(format!("DoT DNS query to {} timed out", client.host))
            })?
    }

    fn client(
        &self,
        target: TlsUpstream,
        tls: &TlsClientOptions,
    ) -> Result<Arc<DotClient>, DnsError> {
        #[cfg(feature = "embed")]
        if crate::resolver::request::isolated() {
            return DotClient::new(&target, tls).map(Arc::new);
        }
        let mut clients = self.0.lock().expect("DoT client pool mutex poisoned");
        Ok(match clients.entry(target) {
            Entry::Occupied(entry) => entry.get().clone(),
            Entry::Vacant(entry) => {
                let client = Arc::new(DotClient::new(entry.key(), tls)?);
                entry.insert(client.clone());
                client
            }
        })
    }
}

struct DotClient {
    host: String,
    tls: TlsClient,
    idle: Mutex<VecDeque<Box<dyn DnsStream>>>,
}

impl DotClient {
    fn new(target: &TlsUpstream, base_tls: &TlsClientOptions) -> Result<Self, DnsError> {
        let mut tls = base_tls.clone();
        if tls.alpn.is_empty() {
            tls.alpn.push("dot".to_owned());
        }
        tls.skip_cert_verify |= target.security.skip_cert_verify;
        let config = TlsClient::rustls_config(&tls, target.security.certificate_name.as_deref())
            .map_err(|error| DnsError::ResolveFailed(error.to_string()))?;
        Ok(Self {
            host: target.host.clone(),
            tls: TlsClient::from_rustls_config(config, tls.server_name),
            idle: Mutex::new(VecDeque::with_capacity(MAX_IDLE_CONNECTIONS)),
        })
    }

    async fn exchange<F>(
        &self,
        query: FramedDnsQuery<'_>,
        id: u16,
        reuse: bool,
        open: impl FnOnce() -> F,
    ) -> Result<Message, DnsError>
    where
        F: Future<Output = Result<Box<dyn DnsStream>, DnsError>>,
    {
        if reuse {
            // Take sole ownership during I/O. On failure or cancellation the
            // stream is dropped, since its next frame can no longer be trusted.
            while let Some(mut stream) = self.take_idle() {
                if let Ok(response) = exchange_checked(query, stream.as_mut(), id).await {
                    self.keep_idle(stream);
                    return Ok(response);
                }
            }
        }
        let tls = self
            .tls
            .connect(open().await?, &self.host)
            .await
            .map_err(|error| DnsError::ResolveFailed(error.to_string()))?;
        let mut stream: Box<dyn DnsStream> = Box::new(tls);
        let response = exchange_checked(query, stream.as_mut(), id).await?;
        if reuse {
            self.keep_idle(stream);
        }
        Ok(response)
    }

    fn take_idle(&self) -> Option<Box<dyn DnsStream>> {
        self.idle
            .lock()
            .expect("DoT idle pool mutex poisoned")
            .pop_back()
    }

    fn keep_idle(&self, stream: Box<dyn DnsStream>) {
        let mut idle = self.idle.lock().expect("DoT idle pool mutex poisoned");
        // Reuse the most recently active stream and evict the oldest outside
        // of the pool lock so releasing a carrier cannot delay other queries.
        let evicted = if idle.len() == MAX_IDLE_CONNECTIONS {
            idle.pop_front()
        } else {
            None
        };
        idle.push_back(stream);
        drop(idle);
        drop(evicted);
    }
}

async fn exchange_checked(
    query: FramedDnsQuery<'_>,
    stream: &mut dyn DnsStream,
    id: u16,
) -> Result<Message, DnsError> {
    let response = query.exchange(stream).await?;
    if response.metadata.id != id {
        return Err(DnsError::Proto("unmatched DoT transaction ID".into()));
    }
    Ok(response)
}
