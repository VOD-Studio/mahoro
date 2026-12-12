//! Fresh key material and optional push updates during an OpenVPN rekey.

use std::io::{self, Read, Write};
use std::time::Duration;

use crate::cipher_policy::{CipherPolicy, DataCipher};
use crate::data_channel::DataChannel;
use crate::key_method::{ClientRecord, RandomPair, SessionKeys, derive_client_keys};
use crate::push::{PushReply, PushStream};
use crate::{KEY_ID_MASK, SessionId, invalid};

use super::exchange_key_method;

pub struct RekeyExchange<'a> {
    previous: &'a PushReply,
    keys: SessionKeys,
    control: PushStream,
    update: Option<PushReply>,
    failed: bool,
}

pub struct Rekeyed {
    pub push: PushReply,
    pub cipher: DataCipher,
    pub data: DataChannel,
    pub auth_pending_timeout: Option<Duration>,
    pub control_remainder: Vec<u8>,
}

/// Exchanges new key-method records and processes any coalesced control text.
/// The caller supplies fresh randoms and drives further optional control reads.
pub fn begin_rekey<'a>(
    tls: &mut (impl Read + Write),
    record: &ClientRecord<'_>,
    previous: &'a PushReply,
    client_session: SessionId,
    server_session: SessionId,
) -> io::Result<RekeyExchange<'a>> {
    let effective = rekey_record(record, previous);
    let (server_random, control) = exchange_key_method(tls, &effective)?;
    rekey_exchange(
        &effective,
        previous,
        server_random,
        &control,
        (client_session, server_session),
    )
}

pub(crate) fn rekey_record<'a>(
    record: &ClientRecord<'a>,
    previous: &'a PushReply,
) -> ClientRecord<'a> {
    match previous.auth_token() {
        Some((user, token)) => ClientRecord {
            username: if user.is_empty() {
                record.username
            } else {
                user
            },
            password: token.as_bytes(),
            ..*record
        },
        None => *record,
    }
}

pub(crate) fn rekey_exchange<'a>(
    effective: &ClientRecord<'_>,
    previous: &'a PushReply,
    server_random: RandomPair,
    control: &[u8],
    (client_session, server_session): (SessionId, SessionId),
) -> io::Result<RekeyExchange<'a>> {
    let keys = derive_client_keys(
        effective.pre_master,
        effective.random,
        &server_random,
        client_session,
        server_session,
        32,
    )?;
    let mut exchange = RekeyExchange {
        previous,
        keys,
        control: PushStream::default(),
        update: None,
        failed: false,
    };
    exchange.input_control(control)?;
    Ok(exchange)
}

impl RekeyExchange<'_> {
    /// Processes TLS bytes read after the key-method record.
    pub fn input_control(&mut self, bytes: &[u8]) -> io::Result<()> {
        let update = self
            .control
            .input(bytes)
            .inspect_err(|_| self.failed = true)?;
        if let Some(update) = update {
            if let Some(saved) = &mut self.update {
                saved.merge_segment(update);
            } else {
                self.update = Some(update);
            }
        }
        Ok(())
    }

    pub fn has_push_update(&self) -> bool {
        self.update.is_some()
    }

    pub fn awaiting_continuation(&self) -> bool {
        self.control.awaiting_continuation()
    }

    pub fn auth_pending_timeout(&self) -> Option<Duration> {
        self.control.auth_pending_timeout()
    }

    /// Uses the cached push when a peer sends no update during the caller's probe.
    pub fn finish(
        mut self,
        policy: &CipherPolicy<'_, impl AsRef<str>>,
        auth: &str,
        key_id: u8,
    ) -> io::Result<Rekeyed> {
        if key_id == 0 || key_id > KEY_ID_MASK {
            return Err(invalid("invalid OpenVPN rekey key ID"));
        }
        if self.failed {
            return Err(invalid("OpenVPN rekey control exchange failed"));
        }
        if self.awaiting_continuation() {
            return Err(invalid("OpenVPN continued rekey push reply is incomplete"));
        }
        let mut push = self.previous.clone();
        if let Some(update) = self.update.take() {
            push.merge_segment(update);
        }
        let cipher = policy.negotiate(&push)?;
        let cipher_size = cipher.key_length();
        self.keys.send.cipher.truncate(cipher_size);
        self.keys.receive.cipher.truncate(cipher_size);
        let data = DataChannel::new(&self.keys, cipher, auth, Some(push.peer_id), key_id)?;
        Ok(Rekeyed {
            push,
            cipher,
            data,
            auth_pending_timeout: self.control.auth_pending_timeout(),
            control_remainder: self.control.into_remainder(),
        })
    }
}
