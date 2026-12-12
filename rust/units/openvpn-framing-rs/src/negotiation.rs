//! Initial key-method and push exchange on an authenticated TLS stream.

use std::io::{self, Read, Write};
use std::time::Duration;

use crate::cipher_policy::{CipherPolicy, DataCipher};
use crate::data_channel::DataChannel;
use crate::key_method::{ClientRecord, ServerRecord, derive_client_keys};
use crate::push::{PushReply, PushStream};
use crate::{SessionId, invalid};

const MAX_CONTROL_BUFFER: usize = 1 << 20;

pub struct Negotiated {
    pub push: PushReply,
    pub cipher: DataCipher,
    pub data: DataChannel,
    pub auth_pending_timeout: Option<Duration>,
    pub control_remainder: Vec<u8>,
}

/// Exchanges the initial key-method record and PUSH_REQUEST over an authenticated TLS stream.
/// The transport supplies the handshake and read deadlines. CBC defaults to HMAC-SHA256.
pub fn negotiate_initial(
    tls: &mut (impl Read + Write),
    record: &ClientRecord<'_>,
    policy: &CipherPolicy<'_>,
    client_session: SessionId,
    server_session: SessionId,
) -> io::Result<Negotiated> {
    negotiate_initial_with_auth(tls, record, policy, "", client_session, server_session)
}

/// Exchanges initial keys with a configured CBC HMAC digest.
pub fn negotiate_initial_with_auth(
    tls: &mut (impl Read + Write),
    record: &ClientRecord<'_>,
    policy: &CipherPolicy<'_>,
    auth: &str,
    client_session: SessionId,
    server_session: SessionId,
) -> io::Result<Negotiated> {
    tls.write_all(&record.encode())?;
    tls.flush()?;
    let mut buffer = Vec::new();
    let mut chunk = [0; 4096];
    let (server, control) = loop {
        match ServerRecord::decode(&buffer) {
            Ok((server, control)) => break (server, control),
            Err(error) if error.kind() == io::ErrorKind::UnexpectedEof => {
                let count = read_more(tls, &mut chunk)?;
                if count > MAX_CONTROL_BUFFER - buffer.len() {
                    return Err(invalid("OpenVPN key-method buffer exceeds 1 MiB"));
                }
                buffer.extend_from_slice(&chunk[..count]);
            }
            Err(error) => return Err(error),
        }
    };
    tls.write_all(b"PUSH_REQUEST\0")?;
    tls.flush()?;
    let mut pushes = PushStream::default();
    let mut push = pushes.input(control)?;
    while push.is_none() {
        let count = read_more(tls, &mut chunk)?;
        push = pushes.input(&chunk[..count])?;
    }
    let push = push.expect("the loop waits for a complete push");
    if push.prefixes.is_empty() {
        return Err(invalid("OpenVPN push reply missing assigned address"));
    }
    let cipher = policy.negotiate(&push)?;
    let keys = derive_client_keys(
        record.pre_master,
        record.random,
        &server.random,
        client_session,
        server_session,
        cipher.key_length(),
    )?;
    let data = DataChannel::new(&keys, cipher, auth, Some(push.peer_id), 0)?;
    let auth_pending_timeout = pushes.auth_pending_timeout();
    Ok(Negotiated {
        push,
        cipher,
        data,
        auth_pending_timeout,
        control_remainder: pushes.into_remainder(),
    })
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
