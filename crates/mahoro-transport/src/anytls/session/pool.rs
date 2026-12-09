use std::collections::{BTreeMap, HashMap};
use std::future::Future;
use std::io;
use std::net::IpAddr;
use std::sync::{Arc, Mutex, Once, Weak};
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncWrite};
use tokio::runtime::Handle;
use tokio::time::{Instant, sleep, timeout};
use tokio_util::sync::CancellationToken;

use super::{ClientPadding, ClientSession, PaddingScheme, Stream, WRITE_TIMEOUT};
use crate::anytls::DEFAULT_PADDING_SCHEME;
use crate::socks5::SocksAddr;

#[cfg(test)]
mod tests;

const DEFAULT_IDLE: Duration = Duration::from_secs(30);
const MIN_CONFIGURED_IDLE: Duration = Duration::from_secs(5);

#[derive(Clone, Copy, Debug, Default)]
pub struct PoolOptions {
    pub idle_check_interval: Duration,
    pub idle_timeout: Duration,
    pub min_idle_sessions: usize,
    pub disable_reuse: bool,
}

/// Owns an AnyTLS client's authenticated carriers and negotiated padding.
pub struct SessionPool(Arc<Pool>);

struct Pool {
    options: PoolOptions,
    padding: ClientPadding,
    password: Box<[u8]>,
    metadata: String,
    state: Mutex<State>,
    closed: CancellationToken,
    cleanup: Once,
}

#[derive(Default)]
struct State {
    sequence: u64,
    sessions: HashMap<u64, Carrier>,
    idle: BTreeMap<u64, Instant>,
}

#[derive(Clone)]
struct Carrier {
    session: ClientSession,
    peer: Option<IpAddr>,
}

impl SessionPool {
    pub fn new(password: Vec<u8>, metadata: String, mut options: PoolOptions) -> io::Result<Self> {
        for interval in [&mut options.idle_check_interval, &mut options.idle_timeout] {
            if *interval <= MIN_CONFIGURED_IDLE {
                *interval = DEFAULT_IDLE;
            }
        }
        Ok(Self(Arc::new(Pool {
            options,
            padding: ClientPadding::new(PaddingScheme::parse(DEFAULT_PADDING_SCHEME)?),
            password: password.into_boxed_slice(),
            metadata,
            state: Mutex::default(),
            closed: CancellationToken::new(),
            cleanup: Once::new(),
        })))
    }

    /// Opens one stream, using the newest idle carrier or establishing a new one.
    pub async fn connect<IO>(
        &self,
        destination: &SocksAddr,
        open: impl Future<Output = io::Result<(IO, Option<IpAddr>)>>,
    ) -> io::Result<(Stream, Option<IpAddr>)>
    where
        IO: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let pool = &self.0;
        tokio::select! {
            biased;
            () = pool.closed.cancelled() => Err(io::ErrorKind::BrokenPipe.into()),
            result = async {
                pool.schedule_cleanup();
                let (sequence, carrier) = match pool.take_idle() {
                    Some(entry) => entry,
                    None => {
                        let (io, peer) = open.await?;
                        let session = ClientSession::start(
                            io, &pool.password, pool.padding.clone(), &pool.metadata,
                        ).await?;
                        let carrier = Carrier { session, peer };
                        (pool.insert(carrier.clone())?, carrier)
                    }
                };

                // A failed or cancelled stream open retires its carrier. A successful
                // open transfers the lease to the logical stream's protocol state.
                let mut lease = Lease { pool: Arc::downgrade(pool), sequence, opened: false };
                let mut stream = carrier.session.open(destination).await?;
                lease.opened = true;
                stream.attach_lease(lease);
                Ok((stream, carrier.peer))
            } => result,
        }
    }

    /// Closes active and idle carriers and cancels any pending dials.
    pub fn close(&self) {
        self.0.closed.cancel();
        let sessions = {
            let mut state = self.0.state.lock().unwrap();
            state.idle.clear();
            std::mem::take(&mut state.sessions)
        };
        for carrier in sessions.into_values() {
            carrier.session.close();
        }
    }
}

impl Drop for SessionPool {
    fn drop(&mut self) {
        self.close();
    }
}

impl Pool {
    fn insert(self: &Arc<Self>, carrier: Carrier) -> io::Result<u64> {
        let token = carrier.session.0.session.closed.clone();
        let sequence = {
            let mut state = self.state.lock().unwrap();
            if self.closed.is_cancelled() {
                return Err(io::ErrorKind::BrokenPipe.into());
            }
            state.sequence = state
                .sequence
                .checked_add(1)
                .ok_or_else(|| io::Error::other("AnyTLS carrier IDs exhausted"))?;
            let sequence = state.sequence;
            state.sessions.insert(sequence, carrier);
            sequence
        };
        let pool = Arc::downgrade(self);
        tokio::spawn(async move {
            token.cancelled().await;
            if let Some(pool) = pool.upgrade() {
                let mut state = pool.state.lock().unwrap();
                state.idle.remove(&sequence);
                state.sessions.remove(&sequence);
            }
        });
        Ok(sequence)
    }

    fn take_idle(&self) -> Option<(u64, Carrier)> {
        let mut state = self.state.lock().unwrap();
        while let Some((id, _)) = state.idle.pop_last() {
            if let Some(carrier) = state.sessions.get(&id)
                && !carrier.session.is_closed()
            {
                return Some((id, carrier.clone()));
            }
        }
        None
    }

    fn schedule_cleanup(self: &Arc<Self>) {
        if self.options.disable_reuse {
            return;
        }
        self.cleanup.call_once(|| {
            let closed = self.closed.clone();
            let interval = self.options.idle_check_interval;
            let pool = Arc::downgrade(self);
            tokio::spawn(async move {
                loop {
                    tokio::select! {
                        () = closed.cancelled() => break,
                        () = sleep(interval) => {}
                    }
                    let Some(pool) = pool.upgrade() else { break };
                    pool.expire_idle(Instant::now());
                }
            });
        });
    }

    fn expire_idle(&self, now: Instant) {
        let expired = {
            let mut state = self.state.lock().unwrap();
            let State { sessions, idle, .. } = &mut *state;
            let mut keep = 0;
            let mut expired = Vec::new();
            for (&id, since) in idle.iter_mut().rev() {
                if sessions
                    .get(&id)
                    .is_none_or(|carrier| carrier.session.is_closed())
                {
                    expired.push(id);
                } else if now.saturating_duration_since(*since) <= self.options.idle_timeout {
                    keep += 1;
                } else if keep < self.options.min_idle_sessions {
                    *since = now;
                    keep += 1;
                } else {
                    expired.push(id);
                }
            }
            expired
                .into_iter()
                .filter_map(|id| {
                    state.idle.remove(&id);
                    state.sessions.remove(&id)
                })
                .collect::<Vec<_>>()
        };
        for carrier in expired {
            carrier.session.close();
        }
    }
}

pub(super) struct Lease {
    pool: Weak<Pool>,
    sequence: u64,
    opened: bool,
}

impl Drop for Lease {
    fn drop(&mut self) {
        let Some(pool) = self.pool.upgrade() else {
            return;
        };
        let reuse = self.opened && !pool.options.disable_reuse;
        let drain = self.opened && pool.options.disable_reuse && !pool.closed.is_cancelled();
        let carrier = {
            let mut state = pool.state.lock().unwrap();
            if reuse
                && !pool.closed.is_cancelled()
                && state
                    .sessions
                    .get(&self.sequence)
                    .is_some_and(|carrier| !carrier.session.is_closed())
            {
                state.idle.insert(self.sequence, Instant::now());
                return;
            }
            if drain {
                state.sessions.get(&self.sequence).cloned()
            } else {
                state.sessions.remove(&self.sequence)
            }
        };
        if let Some(carrier) = carrier {
            if drain && let Ok(runtime) = Handle::try_current() {
                // Preserve the last stream's queued output, including a locally sent FIN.
                runtime.spawn(async move {
                    let _ = timeout(WRITE_TIMEOUT, carrier.session.0.session.flush()).await;
                    carrier.session.close();
                });
            } else {
                carrier.session.close();
            }
        }
    }
}
