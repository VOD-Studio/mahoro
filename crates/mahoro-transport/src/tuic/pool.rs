//! Client pool shared by a TUIC outbound (`transport/tuic/pool_client.go`).
//!
//! TCP and UDP use separate clients, so they never share a QUIC connection.

use std::future::Future;
use std::io;
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant};

use super::v5::Address;
use super::v5::client::{
    Association, Client, ClientOptions, Dialed, TcpStream, is_too_many_open_streams,
};

/// Idle clients other than the best one are closed after this long.
const IDLE_CLIENT: Duration = Duration::from_secs(30 * 60);

pub struct Pool {
    options: Arc<ClientOptions>,
    tcp: Mutex<Vec<Client>>,
    udp: Mutex<Vec<Client>>,
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

impl Pool {
    #[must_use]
    pub fn new(options: ClientOptions) -> Self {
        Self {
            options: Arc::new(options),
            tcp: Mutex::new(Vec::new()),
            udp: Mutex::new(Vec::new()),
        }
    }

    fn clients(&self, udp: bool) -> &Mutex<Vec<Client>> {
        if udp { &self.udp } else { &self.tcp }
    }

    fn new_client(&self, udp: bool) -> Client {
        let client = Client::new(self.options.clone(), udp);
        client.set_last_visited(Instant::now());
        lock(self.clients(udp)).insert(0, client.clone());
        client
    }

    /// Picks the client with the fewest open streams, the first one on ties, and closes idle
    /// clients other than that one.
    fn client(&self, udp: bool) -> Client {
        let best = {
            let mut clients = lock(self.clients(udp));
            let mut best: Option<Client> = None;
            for client in clients.iter() {
                if best
                    .as_ref()
                    .is_none_or(|best| client.open_streams() < best.open_streams())
                {
                    best = Some(client.clone());
                }
            }
            let now = Instant::now();
            clients.retain(|client| {
                let idle = best.as_ref().is_none_or(|best| !client.same(best))
                    && client.open_streams() == 0
                    && now.saturating_duration_since(client.last_visited()) > IDLE_CLIENT;
                if idle {
                    let client = client.clone();
                    tokio::spawn(async move { client.close().await });
                }
                !idle
            });
            best
        };
        match best {
            Some(client) => {
                client.set_last_visited(Instant::now());
                client
            }
            None => self.new_client(udp),
        }
    }

    pub async fn open_tcp<D, F>(&self, target: &Address, dial: &D) -> io::Result<TcpStream>
    where
        D: Fn() -> F,
        F: Future<Output = io::Result<Dialed>>,
    {
        match self.client(false).open_tcp(target, dial).await {
            Err(error) if is_too_many_open_streams(&error) => {
                self.new_client(false).open_tcp(target, dial).await
            }
            result => result,
        }
    }

    pub async fn associate<D, F>(&self, dial: &D) -> io::Result<Association>
    where
        D: Fn() -> F,
        F: Future<Output = io::Result<Dialed>>,
    {
        match self.client(true).associate(dial).await {
            Err(error) if is_too_many_open_streams(&error) => {
                self.new_client(true).associate(dial).await
            }
            result => result,
        }
    }
}
