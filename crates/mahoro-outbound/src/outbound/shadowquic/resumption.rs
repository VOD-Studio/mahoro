use std::sync::{Arc, Mutex};

use quinn_jls::rustls::NamedGroup;
use quinn_jls::rustls::client::{
    ClientSessionMemoryCache, ClientSessionStore, Tls12ClientSessionValue, Tls13ClientSessionValue,
};
use quinn_jls::rustls::pki_types::ServerName;

type Ticket = (ServerName<'static>, Tls13ClientSessionValue);

enum ReceivedTickets {
    Pending(Vec<Ticket>),
    Verified,
}

/// Isolate tickets received during the current handshake until the peer proves its JLS identity.
pub(super) struct SessionTickets {
    cache: Arc<ClientSessionMemoryCache>,
    received: Mutex<ReceivedTickets>,
}

impl SessionTickets {
    pub(super) fn new(cache: Arc<ClientSessionMemoryCache>) -> Self {
        Self {
            cache,
            received: Mutex::new(ReceivedTickets::Pending(Vec::new())),
        }
    }

    pub(super) fn verified(&self) {
        let mut received = self.received.lock().expect("ShadowQUIC session tickets");
        if let ReceivedTickets::Pending(tickets) =
            std::mem::replace(&mut *received, ReceivedTickets::Verified)
        {
            for (name, ticket) in tickets {
                self.cache.insert_tls13_ticket(name, ticket);
            }
        }
    }
}

impl std::fmt::Debug for SessionTickets {
    fn fmt(&self, fmt: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        fmt.debug_struct("SessionTickets").finish_non_exhaustive()
    }
}

impl ClientSessionStore for SessionTickets {
    fn set_kx_hint(&self, name: ServerName<'static>, group: NamedGroup) {
        if matches!(
            *self.received.lock().expect("ShadowQUIC session tickets"),
            ReceivedTickets::Verified
        ) {
            self.cache.set_kx_hint(name, group);
        }
    }

    fn kx_hint(&self, name: &ServerName<'_>) -> Option<NamedGroup> {
        self.cache.kx_hint(name)
    }

    fn set_tls12_session(&self, _: ServerName<'static>, _: Tls12ClientSessionValue) {}

    fn tls12_session(&self, _: &ServerName<'_>) -> Option<Tls12ClientSessionValue> {
        None
    }

    fn remove_tls12_session(&self, _: &ServerName<'static>) {}

    fn insert_tls13_ticket(&self, name: ServerName<'static>, ticket: Tls13ClientSessionValue) {
        match &mut *self.received.lock().expect("ShadowQUIC session tickets") {
            ReceivedTickets::Pending(tickets) if tickets.len() < 8 => tickets.push((name, ticket)),
            ReceivedTickets::Pending(_) => {}
            ReceivedTickets::Verified => self.cache.insert_tls13_ticket(name, ticket),
        }
    }

    fn take_tls13_ticket(&self, name: &ServerName<'static>) -> Option<Tls13ClientSessionValue> {
        self.cache.take_tls13_ticket(name)
    }
}
