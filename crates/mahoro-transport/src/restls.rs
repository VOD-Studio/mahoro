//! Restls handshakes and authenticated records.

mod client;
mod hello;
mod records;
mod relay;
mod script;

use std::io;
use std::sync::Arc;

use subtle::ConstantTimeEq;
use tokio::io::{AsyncWrite, AsyncWriteExt, DuplexStream};
use tokio::sync::watch;

pub use client::{RestlsClient, RestlsStream};
use hello::{ClientHello, Messages, RETRY_RANDOM, ServerHello};
use records::{Direction, Reader};
use script::{Command, ServerScript, server_script};

use crate::sing_mux::MuxStream;

const HEADER_LEN: usize = 5;
const CCS: u8 = 20;
const ALERT: u8 = 21;
const HANDSHAKE: u8 = 22;
const APPLICATION: u8 = 23;
const CCS_RECORD: [u8; 6] = [CCS, 3, 3, 0, 1, 1];

fn invalid(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

type Carrier = dyn MuxStream;

#[derive(Clone)]
struct Session {
    secret: [u8; 32],
    server_random: [u8; 32],
    tls12_gcm: bool,
    parrot_gcm: bool,
}

impl Session {
    fn record_auth(&self, to_client: bool, counter: u64) -> blake3::Hasher {
        let mut hash = blake3::Hasher::new_keyed(&self.secret);
        let direction: &[u8] = if to_client {
            b"server-to-client"
        } else {
            b"client-to-server"
        };
        hash.update(&self.server_random)
            .update(direction)
            .update(&counter.to_be_bytes());
        hash
    }

    fn mask_server_auth(&mut self, record: &mut [u8]) {
        let digest = blake3::keyed_hash(&self.secret, &self.server_random);
        let mut offset = HEADER_LEN;
        if self.tls12_gcm && record.get(offset..offset + 8) == Some(&[0; 8]) {
            self.parrot_gcm = true;
            offset += 8;
        }
        for (byte, mask) in record[offset..].iter_mut().zip(&digest.as_bytes()[..16]) {
            *byte ^= mask;
        }
    }
}

pub struct RestlsServer {
    secret: [u8; 32],
    script: Arc<ServerScript>,
    minimum: usize,
}

pub enum Accepted<IO, Upstream> {
    Authenticated(DuplexStream),
    Fallback(IO, Upstream),
}

#[derive(Default)]
struct Established {
    server_counter: u64,
    client_finished: Vec<u8>,
    first: Option<(Vec<u8>, Command)>,
}

impl RestlsServer {
    pub fn new(password: &str, script: &str, min_record_len: i64) -> Result<Self, String> {
        Ok(Self {
            secret: blake3::derive_key("restls-traffic-key", password.as_bytes()),
            script: server_script(script)?,
            minimum: if min_record_len <= 0 {
                15
            } else {
                usize::try_from(min_record_len)
                    .unwrap_or(usize::MAX)
                    .min(records::MAX_PLAINTEXT)
            },
        })
    }

    pub async fn accept<IO, Upstream>(
        &self,
        mut client: IO,
        mut upstream: Upstream,
        listener_shutdown: Option<watch::Receiver<()>>,
    ) -> io::Result<Accepted<IO, Upstream>>
    where
        IO: MuxStream + 'static,
        Upstream: MuxStream + 'static,
    {
        let mut client_records = Reader::default();
        let mut upstream_records = Reader::default();
        let first_client = match client_records.next(&mut client).await {
            Ok(record) => record,
            Err(error) => {
                let partial = client_records.take_partial();
                if partial.is_empty() {
                    return Err(error);
                }
                send(&mut upstream, &partial).await?;
                return Ok(Accepted::Fallback(client, upstream));
            }
        };
        send(&mut upstream, &first_client).await?;
        let Some(hello) = ClientHello::parse(&first_client) else {
            return Ok(Accepted::Fallback(client, upstream));
        };
        let first_server = match upstream_records.next(&mut upstream).await {
            Ok(record) => record,
            Err(error) => {
                let partial = upstream_records.take_partial();
                if partial.is_empty() {
                    return Err(error);
                }
                send(&mut client, &partial).await?;
                return Ok(Accepted::Fallback(client, upstream));
            }
        };
        send(&mut client, &first_server).await?;
        let Some(server) = ServerHello::parse(&first_server) else {
            return Ok(Accepted::Fallback(client, upstream));
        };
        if server.random == RETRY_RANDOM {
            return Ok(Accepted::Fallback(client, upstream));
        }

        let mut session = Session {
            secret: self.secret,
            server_random: server.random,
            tls12_gcm: server.tls12_gcm,
            parrot_gcm: false,
        };
        let mut handshake = Handshake {
            client: &mut client,
            upstream: &mut upstream,
            client_records: &mut client_records,
            upstream_records: &mut upstream_records,
        };
        let established = if server.tls13 {
            if hello.id.len() != 32
                || !hello
                    .client_auth(&self.secret)
                    .is_some_and(|hash| bool::from(hello.id[..16].ct_eq(&hash.as_bytes()[..16])))
            {
                return Ok(Accepted::Fallback(client, upstream));
            }
            handshake.tls13(&mut session, server.resumed).await?
        } else {
            let mut authenticated = false;
            match handshake
                .tls12(&mut session, &hello, &first_server, &mut authenticated)
                .await
            {
                Ok(established) => established,
                Err(error) if authenticated => return Err(error),
                Err(_) => return Ok(Accepted::Fallback(client, upstream)),
            }
        };
        Ok(Accepted::Authenticated(relay::start(
            client,
            upstream,
            (client_records, upstream_records),
            session,
            established,
            self.script.clone(),
            self.minimum,
            listener_shutdown,
        )))
    }
}

async fn send(stream: &mut (impl AsyncWrite + Unpin + ?Sized), record: &[u8]) -> io::Result<()> {
    stream.write_all(record).await?;
    stream.flush().await
}

struct Handshake<'a> {
    client: &'a mut Carrier,
    upstream: &'a mut Carrier,
    client_records: &'a mut Reader,
    upstream_records: &'a mut Reader,
}

impl Handshake<'_> {
    async fn tls13(&mut self, session: &mut Session, resumed: bool) -> io::Result<Established> {
        let ccs = self.upstream_records.next(&mut self.upstream).await?;
        if ccs[0] != CCS {
            return Err(invalid(
                "restls: TLS 1.3 encrypted server flight before CCS",
            ));
        }
        send(self.client, &ccs).await?;
        let mut first = self.upstream_records.next(&mut self.upstream).await?;
        if first[0] != APPLICATION {
            return Err(invalid("restls: expected TLS 1.3 encrypted server flight"));
        }
        session.mask_server_auth(&mut first);
        send(self.client, &first).await?;

        let mut extra_records = 0_u64;
        let mut client_ccs = false;
        let mut record = loop {
            tokio::select! {
                from_server = self.upstream_records.next(&mut self.upstream) => {
                    let from_server = from_server?;
                    if from_server[0] != APPLICATION {
                        return Err(invalid("restls: unexpected TLS 1.3 server record"));
                    }
                    send(self.client, &from_server).await?;
                    extra_records += 1;
                }
                from_client = self.client_records.next(&mut self.client) => {
                    let from_client = from_client?;
                    match from_client[0] {
                        APPLICATION => break from_client,
                        CCS if !client_ccs && from_client == CCS_RECORD => {
                            client_ccs = true;
                            send(self.upstream, &from_client).await?;
                        }
                        _ => return Err(invalid("restls: unexpected TLS 1.3 client record")),
                    }
                }
            }
        };
        let mut previous = Vec::new();
        let mut client_flight = 0;
        loop {
            if record[0] != APPLICATION {
                return Err(invalid(
                    "restls: unexpected TLS 1.3 encrypted client record",
                ));
            }
            if !previous.is_empty()
                && let Ok(first) =
                    records::open(session, Direction::ToServer, 0, &record, &previous)
            {
                let expected = if resumed {
                    1
                } else if client_flight > 1 {
                    4
                } else {
                    3
                };
                return Ok(Established {
                    server_counter: extra_records.saturating_sub(expected),
                    first: Some(first),
                    ..Established::default()
                });
            }
            send(self.upstream, &record).await?;
            previous = record;
            client_flight += 1;
            record = self.client_records.next(&mut self.client).await?;
        }
    }

    async fn tls12(
        &mut self,
        session: &mut Session,
        hello: &ClientHello<'_>,
        first_server: &[u8],
        authenticated: &mut bool,
    ) -> io::Result<Established> {
        let mut curve = None;
        let mut messages = Messages::default();
        let mut server_done = inspect_server_flight(&mut messages, first_server, &mut curve)?;
        while !server_done {
            let record = read_and_send(self.upstream_records, self.upstream, self.client).await?;
            match record[0] {
                HANDSHAKE => {
                    server_done = inspect_server_flight(&mut messages, &record, &mut curve)?
                }
                CCS => {
                    let tag = blake3::keyed_hash(&session.secret, hello.ticket);
                    if hello.ticket.is_empty()
                        || hello.id.len() != 32
                        || !bool::from(hello.id[24..].ct_eq(&tag.as_bytes()[..8]))
                    {
                        return Err(invalid("restls: bad TLS 1.2 session ticket auth"));
                    }
                    *authenticated = true;
                    self.tls12_server_finished(session).await?;
                    let ccs = self.client_records.next(&mut self.client).await?;
                    if ccs != CCS_RECORD {
                        return Err(invalid("restls: invalid resumed TLS 1.2 client CCS"));
                    }
                    send(self.upstream, &ccs).await?;
                    let finished = self.client_records.next(&mut self.client).await?;
                    if finished[0] != HANDSHAKE {
                        return Err(invalid("restls: invalid resumed TLS 1.2 client flight"));
                    }
                    send(self.upstream, &finished).await?;
                    return Ok(Established {
                        client_finished: finished,
                        ..Established::default()
                    });
                }
                _ => return Err(invalid("restls: unexpected TLS 1.2 server record")),
            }
        }
        let mut messages = Messages::default();
        let mut seen_ccs = false;
        loop {
            let record = read_and_send(self.client_records, self.client, self.upstream).await?;
            if record[0] == CCS {
                if seen_ccs || record != CCS_RECORD {
                    return Err(invalid("restls: invalid TLS 1.2 client CCS"));
                }
                seen_ccs = true;
                continue;
            }
            if seen_ccs {
                break;
            }
            if record[0] == HANDSHAKE
                && !*authenticated
                && let Some(curve) = curve
            {
                let mut auth_error = None;
                messages.inspect(&record, |kind, body| {
                    if kind != 16 {
                        return true;
                    }
                    match authenticate_key_exchange(session, hello, curve, body) {
                        Ok(()) => *authenticated = true,
                        Err(error) => auth_error = Some(error),
                    }
                    false
                })?;
                if let Some(error) = auth_error {
                    return Err(error);
                }
            }
        }
        if !*authenticated {
            return Err(invalid(
                "restls: TLS 1.2 ClientKeyExchange was not authenticated",
            ));
        }
        loop {
            let record = self.upstream_records.next(&mut self.upstream).await?;
            if !matches!(record[0], HANDSHAKE | CCS) {
                return Err(invalid("restls: expected TLS 1.2 server CCS"));
            }
            send(self.client, &record).await?;
            if record[0] == CCS {
                break;
            }
        }
        self.tls12_server_finished(session).await?;
        Ok(Established::default())
    }

    async fn tls12_server_finished(&mut self, session: &mut Session) -> io::Result<()> {
        let mut record = self.upstream_records.next(&mut self.upstream).await?;
        if record[0] != HANDSHAKE {
            return Err(invalid("restls: expected TLS 1.2 ServerFinished"));
        }
        session.mask_server_auth(&mut record);
        send(self.client, &record).await
    }
}

fn inspect_server_flight(
    messages: &mut Messages,
    record: &[u8],
    curve: &mut Option<u16>,
) -> io::Result<bool> {
    let mut done = false;
    messages.inspect(record, |kind, body| {
        if kind == 12
            && let [3, hi, lo, ..] = body
        {
            *curve = Some(u16::from_be_bytes([*hi, *lo]));
        }
        done = kind == 14;
        !done
    })?;
    Ok(done)
}

async fn read_and_send(
    reader: &mut Reader,
    input: &mut Carrier,
    output: &mut Carrier,
) -> io::Result<Vec<u8>> {
    match reader.next(input).await {
        Ok(record) => {
            send(output, &record).await?;
            Ok(record)
        }
        Err(error) => {
            send(output, &reader.take_partial()).await?;
            Err(error)
        }
    }
}

fn authenticate_key_exchange(
    session: &Session,
    hello: &ClientHello<'_>,
    curve: u16,
    body: &[u8],
) -> io::Result<()> {
    let index = match curve {
        29 => 0,
        23 => 1,
        24 => 2,
        _ => return Err(invalid("restls: unsupported TLS 1.2 curve")),
    };
    let Some((&length, share)) = body.split_first() else {
        return Err(invalid("restls: malformed TLS 1.2 ClientKeyExchange"));
    };
    if share.len() != usize::from(length) || hello.id.len() != 32 {
        return Err(invalid("restls: malformed TLS 1.2 client authentication"));
    }
    let layout = if hello.ticket.is_empty() {
        [0, 11, 22, 32]
    } else {
        [0, 8, 16, 24]
    };
    let start = layout[index];
    let end = layout[index + 1];
    let hash = blake3::keyed_hash(&session.secret, share);
    if !bool::from(hello.id[start..end].ct_eq(&hash.as_bytes()[..end - start])) {
        return Err(invalid("restls: bad TLS 1.2 client auth"));
    }
    Ok(())
}
