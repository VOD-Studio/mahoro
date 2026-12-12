//! Initial key-method and push exchange on an authenticated TLS stream.

mod rekey;

use std::io::{self, Read, Write};
use std::time::Duration;

use crate::cipher_policy::{CipherPolicy, DataCipher};
use crate::data_channel::DataChannel;
use crate::data_payload::{DataPayload, PING_PACKET, PayloadCodec};
use crate::key_method::{ClientRecord, RandomPair, ServerRecord, derive_client_keys};
use crate::push::{PushReply, PushStream};
use crate::{SessionId, invalid};
pub use rekey::{RekeyExchange, Rekeyed, begin_rekey};
pub(crate) use rekey::{rekey_exchange, rekey_record};

pub(crate) const MAX_CONTROL_BUFFER: usize = 1 << 20;

pub struct Negotiated {
    pub push: PushReply,
    pub cipher: DataCipher,
    pub data: DataChannel,
    pub auth_pending_timeout: Option<Duration>,
    pub control_remainder: Vec<u8>,
    pub(crate) payload: PayloadCodec,
}

impl Negotiated {
    pub fn encrypt_packet(&mut self, packet: &[u8]) -> io::Result<Vec<u8>> {
        self.data.encrypt(&self.payload.encode(packet))
    }

    pub fn encrypt_ping(&mut self) -> io::Result<Vec<u8>> {
        self.data.encrypt(&PING_PACKET)
    }

    pub fn decrypt_packet(&mut self, packet: &[u8]) -> io::Result<DataPayload> {
        self.payload.decode(self.data.decrypt(packet)?)
    }
}

#[derive(Clone, Copy, Debug, Default)]
pub struct NegotiationOptions<'a> {
    pub auth: &'a str,
    pub comp_lzo: bool,
}

/// Exchanges the initial key-method record and PUSH_REQUEST over an authenticated TLS stream.
/// The transport supplies the handshake and read deadlines. CBC defaults to HMAC-SHA256.
pub fn negotiate_initial(
    tls: &mut (impl Read + Write),
    record: &ClientRecord<'_>,
    policy: &CipherPolicy<'_, impl AsRef<str>>,
    client_session: SessionId,
    server_session: SessionId,
) -> io::Result<Negotiated> {
    negotiate_initial_with_auth(tls, record, policy, "", client_session, server_session)
}

/// Exchanges initial keys with a configured CBC HMAC digest.
pub fn negotiate_initial_with_auth(
    tls: &mut (impl Read + Write),
    record: &ClientRecord<'_>,
    policy: &CipherPolicy<'_, impl AsRef<str>>,
    auth: &str,
    client_session: SessionId,
    server_session: SessionId,
) -> io::Result<Negotiated> {
    negotiate_initial_with_options(
        tls,
        record,
        policy,
        NegotiationOptions {
            auth,
            ..NegotiationOptions::default()
        },
        client_session,
        server_session,
    )
}

/// Exchanges initial keys and configures data payload framing.
pub fn negotiate_initial_with_options(
    tls: &mut (impl Read + Write),
    record: &ClientRecord<'_>,
    policy: &CipherPolicy<'_, impl AsRef<str>>,
    options: NegotiationOptions<'_>,
    client_session: SessionId,
    server_session: SessionId,
) -> io::Result<Negotiated> {
    let (server_random, control) = exchange_key_method(tls, record)?;
    let mut chunk = [0; 4096];
    tls.write_all(b"PUSH_REQUEST\0")?;
    tls.flush()?;
    let mut pushes = PushStream::default();
    let mut push = pushes.input(&control)?;
    while push.is_none() {
        let count = read_more(tls, &mut chunk)?;
        push = pushes.input(&chunk[..count])?;
    }
    let push = push.expect("the loop waits for a complete push");
    finish_initial(
        record,
        server_random,
        policy,
        options,
        (client_session, server_session),
        push,
        pushes,
    )
}

pub(crate) fn finish_initial(
    record: &ClientRecord<'_>,
    server_random: RandomPair,
    policy: &CipherPolicy<'_, impl AsRef<str>>,
    options: NegotiationOptions<'_>,
    (client_session, server_session): (SessionId, SessionId),
    push: PushReply,
    pushes: PushStream,
) -> io::Result<Negotiated> {
    if push.prefixes.is_empty() {
        return Err(invalid("OpenVPN push reply missing assigned address"));
    }
    let cipher = policy.negotiate(&push)?;
    let keys = derive_client_keys(
        record.pre_master,
        record.random,
        &server_random,
        client_session,
        server_session,
        cipher.key_length(),
    )?;
    let data = DataChannel::new(&keys, cipher, options.auth, Some(push.peer_id), 0)?;
    let auth_pending_timeout = pushes.auth_pending_timeout();
    Ok(Negotiated {
        push,
        cipher,
        data,
        auth_pending_timeout,
        control_remainder: pushes.into_remainder(),
        payload: PayloadCodec::new(options.comp_lzo),
    })
}

fn exchange_key_method(
    tls: &mut (impl Read + Write),
    record: &ClientRecord<'_>,
) -> io::Result<(RandomPair, Vec<u8>)> {
    tls.write_all(&record.encode())?;
    tls.flush()?;
    let mut buffer = Vec::new();
    let mut chunk = [0; 4096];
    loop {
        match ServerRecord::decode(&buffer) {
            Ok((server, control)) => return Ok((server.random, control.to_vec())),
            Err(error) if error.kind() == io::ErrorKind::UnexpectedEof => {
                let count = read_more(tls, &mut chunk)?;
                if count > MAX_CONTROL_BUFFER - buffer.len() {
                    return Err(invalid("OpenVPN key-method buffer exceeds 1 MiB"));
                }
                buffer.extend_from_slice(&chunk[..count]);
            }
            Err(error) => return Err(error),
        }
    }
}

fn read_more(input: &mut impl Read, buffer: &mut [u8]) -> io::Result<usize> {
    loop {
        match input.read(buffer) {
            Ok(0) => {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "OpenVPN TLS control exchange ended before the reply",
                ));
            }
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            result => return result,
        }
    }
}
