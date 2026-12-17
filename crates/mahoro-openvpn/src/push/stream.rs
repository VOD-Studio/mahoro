use std::io;
use std::num::IntErrorKind;
use std::time::Duration;

use super::PushReply;
use crate::invalid;

const MAX_BUFFER: usize = 1 << 20;
const DEFAULT_AUTH_PENDING: Duration = Duration::from_secs(60);
const MAX_AUTH_PENDING: Duration = Duration::from_secs(1800);

#[derive(Default)]
pub struct PushStream {
    buffer: Vec<u8>,
    reply: Option<PushReply>,
    auth_pending: Option<Duration>,
}

impl PushStream {
    /// Parses NUL-terminated control text and merges any PUSH_REPLY continuation.
    pub fn input(&mut self, bytes: &[u8]) -> io::Result<Option<PushReply>> {
        if bytes.len() > MAX_BUFFER - self.buffer.len() {
            return Err(invalid("OpenVPN TLS control buffer exceeds 1 MiB"));
        }
        self.buffer.extend_from_slice(bytes);
        let Some(end) = self.buffer.iter().rposition(|&byte| byte == 0) else {
            return Ok(None);
        };
        let messages = self.buffer[..end].split(|&byte| byte == 0);
        if messages.clone().any(|msg| msg.starts_with(b"AUTH_FAILED")) {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "OpenVPN authentication failed",
            ));
        }
        let mut found_reply = false;
        for msg in messages {
            if [b"RESTART".as_slice(), b"HALT", b"EXIT"]
                .iter()
                .any(|prefix| msg.starts_with(prefix))
            {
                return Err(io::Error::new(
                    io::ErrorKind::ConnectionAborted,
                    "OpenVPN server terminated the control session",
                ));
            }
            if msg.starts_with(b"PUSH_REPLY") {
                let message = std::str::from_utf8(msg)
                    .map_err(|_| invalid("invalid UTF-8 in OpenVPN push reply"))?;
                let segment = PushReply::parse_segment(message)?;
                if let Some(reply) = self.reply.as_mut() {
                    reply.merge_segment(segment);
                } else {
                    self.reply = Some(segment);
                }
                found_reply = true;
            } else if let Some(rest) = msg.strip_prefix(b"AUTH_PENDING") {
                self.auth_pending = Some(auth_pending_timeout(rest));
            }
        }
        self.buffer.drain(..=end);
        if found_reply
            && self
                .reply
                .as_ref()
                .is_some_and(|reply| reply.continuation != 2)
        {
            Ok(self.reply.take())
        } else {
            Ok(None)
        }
    }

    pub fn auth_pending_timeout(&self) -> Option<Duration> {
        self.auth_pending
    }

    pub(crate) fn awaiting_continuation(&self) -> bool {
        self.reply
            .as_ref()
            .is_some_and(|reply| reply.continuation == 2)
    }

    pub fn into_remainder(self) -> Vec<u8> {
        self.buffer
    }
}

fn auth_pending_timeout(input: &[u8]) -> Duration {
    let mut timeout = DEFAULT_AUTH_PENDING;
    let Ok(fields) = std::str::from_utf8(input) else {
        return timeout;
    };
    for field in fields.split(',') {
        let mut words = field.split_whitespace();
        if words.next() != Some("timeout") {
            continue;
        }
        let Some(value) = words.next() else {
            continue;
        };
        if words.next().is_some() || !value.bytes().all(|byte| byte.is_ascii_digit()) {
            continue;
        }
        match value.parse::<u64>() {
            Ok(seconds) => timeout = Duration::from_secs(seconds).min(MAX_AUTH_PENDING),
            Err(error) if *error.kind() == IntErrorKind::PosOverflow => timeout = MAX_AUTH_PENDING,
            Err(_) => (),
        }
    }
    timeout
}
