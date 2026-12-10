//! Client pool shared by a TUIC outbound (`transport/tuic/pool_client.go`).
//!
//! TCP and UDP use separate clients, so they never share a QUIC connection.

use std::future::Future;
use std::io;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use super::types::{Dialed, is_too_many_open_streams, lock};
use super::v5::Address;
use super::{v4, v5};

/// Idle clients other than the best one are closed after this long.
const IDLE_CLIENT: Duration = Duration::from_secs(30 * 60);

/// A version's client as the pool sees it.
pub trait PoolClient: Clone + Send + Sync + 'static {
    type Options: Send + Sync + 'static;

    fn create(options: Arc<Self::Options>, udp: bool) -> Self;
    fn stream_count(&self) -> i64;
    fn visited(&self) -> Instant;
    fn visit(&self, at: Instant);
    fn is(&self, other: &Self) -> bool;
    /// `Close` in the background.
    fn close_later(&self);
}

macro_rules! pool_client {
    ($client:ty, $options:ty) => {
        impl PoolClient for $client {
            type Options = $options;

            fn create(options: Arc<Self::Options>, udp: bool) -> Self {
                Self::new(options, udp)
            }

            fn stream_count(&self) -> i64 {
                self.open_streams()
            }

            fn visited(&self) -> Instant {
                self.last_visited()
            }

            fn visit(&self, at: Instant) {
                self.set_last_visited(at);
            }

            fn is(&self, other: &Self) -> bool {
                self.same(other)
            }

            fn close_later(&self) {
                let client = self.clone();
                tokio::spawn(async move { client.close().await });
            }
        }
    };
}

pool_client!(v4::client::Client, v4::client::ClientOptions);
pool_client!(v5::client::Client, v5::client::ClientOptions);

pub struct Pool<C: PoolClient> {
    options: Arc<C::Options>,
    tcp: Mutex<Vec<C>>,
    udp: Mutex<Vec<C>>,
}

impl<C: PoolClient> Pool<C> {
    #[must_use]
    pub fn new(options: C::Options) -> Self {
        Self {
            options: Arc::new(options),
            tcp: Mutex::new(Vec::new()),
            udp: Mutex::new(Vec::new()),
        }
    }

    fn clients(&self, udp: bool) -> &Mutex<Vec<C>> {
        if udp { &self.udp } else { &self.tcp }
    }

    fn new_client(&self, udp: bool) -> C {
        let client = C::create(self.options.clone(), udp);
        client.visit(Instant::now());
        lock(self.clients(udp)).insert(0, client.clone());
        client
    }

    /// Picks the client with the fewest open streams, the first one on ties, and closes idle
    /// clients other than that one.
    fn client(&self, udp: bool) -> C {
        let best = {
            let mut clients = lock(self.clients(udp));
            let mut best: Option<C> = None;
            for client in clients.iter() {
                if best
                    .as_ref()
                    .is_none_or(|best| client.stream_count() < best.stream_count())
                {
                    best = Some(client.clone());
                }
            }
            let now = Instant::now();
            clients.retain(|client| {
                let idle = best.as_ref().is_none_or(|best| !client.is(best))
                    && client.stream_count() == 0
                    && now.saturating_duration_since(client.visited()) > IDLE_CLIENT;
                if idle {
                    client.close_later();
                }
                !idle
            });
            best
        };
        match best {
            Some(client) => {
                client.visit(Instant::now());
                client
            }
            None => self.new_client(udp),
        }
    }

    /// Runs `operation` on the best client, or on a new one when that client is full.
    async fn with_client<T, Fut>(&self, udp: bool, operation: impl Fn(C) -> Fut) -> io::Result<T>
    where
        Fut: Future<Output = io::Result<T>>,
    {
        match operation(self.client(udp)).await {
            Err(error) if is_too_many_open_streams(&error) => operation(self.new_client(udp)).await,
            result => result,
        }
    }
}

impl Pool<v4::client::Client> {
    pub async fn open_tcp<D, F>(
        &self,
        target: &Address,
        dial: &D,
    ) -> io::Result<v4::client::TcpStream>
    where
        D: Fn() -> F,
        F: Future<Output = io::Result<Dialed>>,
    {
        self.with_client(false, |client| async move {
            client.open_tcp(target, dial).await
        })
        .await
    }

    pub async fn associate<D, F>(&self, dial: &D) -> io::Result<v4::client::Association>
    where
        D: Fn() -> F,
        F: Future<Output = io::Result<Dialed>>,
    {
        self.with_client(true, |client| async move { client.associate(dial).await })
            .await
    }
}

impl Pool<v5::client::Client> {
    pub async fn open_tcp<D, F>(
        &self,
        target: &Address,
        dial: &D,
    ) -> io::Result<v5::client::TcpStream>
    where
        D: Fn() -> F,
        F: Future<Output = io::Result<Dialed>>,
    {
        self.with_client(false, |client| async move {
            client.open_tcp(target, dial).await
        })
        .await
    }

    pub async fn associate<D, F>(&self, dial: &D) -> io::Result<v5::client::Association>
    where
        D: Fn() -> F,
        F: Future<Output = io::Result<Dialed>>,
    {
        self.with_client(true, |client| async move { client.associate(dial).await })
            .await
    }
}
