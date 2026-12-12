//! Data-key selection while a new OpenVPN epoch becomes active.

use std::io;
use std::time::{Duration, Instant};

use crate::data_channel::DataChannel;
use crate::data_epoch::is_data_packet;
use crate::{KEY_ID_MASK, invalid};

const AUTH_SELECTION_WINDOW: Duration = Duration::from_secs(60);
pub const DEFAULT_TRANSITION_WINDOW: Duration = Duration::from_secs(3600);

/// Zero belongs to the initial epoch. Subsequent epochs cycle from one to seven.
pub fn next_key_id(current: u8) -> u8 {
    let next = current.wrapping_add(1) & KEY_ID_MASK;
    next.max(1)
}

struct Transition {
    retire_at: Instant,
    promote_at: Instant,
}

struct Retiring {
    channel: DataChannel,
    transition: Transition,
}

pub struct DataEpochs {
    current: DataChannel,
    retiring: Option<Retiring>,
    pending: Option<Transition>,
    use_current: bool,
    transition_window: Duration,
}

impl DataEpochs {
    pub fn new(channel: DataChannel, transition_window: Duration) -> Self {
        Self {
            current: channel,
            retiring: None,
            pending: None,
            use_current: true,
            transition_window,
        }
    }

    pub(crate) fn set_transition_window(&mut self, window: Duration) {
        self.transition_window = window;
    }

    /// Starts both deadlines when the peer's authenticated soft reset is accepted.
    pub fn prepare_rekey(&mut self, accepted_at: Instant) -> io::Result<()> {
        if self.pending.is_none() {
            self.pending = Some(self.transition_at(accepted_at)?);
        }
        Ok(())
    }

    pub(crate) fn pending_retirement(&self) -> Option<Instant> {
        self.pending.as_ref().map(|pending| pending.retire_at)
    }

    /// Installs the authenticated key while keeping the previous epoch available.
    pub fn install(&mut self, channel: DataChannel, now: Instant) -> io::Result<()> {
        if channel.key_id() != next_key_id(self.current.key_id()) {
            return Err(invalid(
                "OpenVPN data channel key ID does not follow the current epoch",
            ));
        }
        let transition = match self.pending.take() {
            Some(transition) => transition,
            None => self.transition_at(now)?,
        };
        let old = std::mem::replace(&mut self.current, channel);
        self.retiring = Some(Retiring {
            channel: old,
            transition,
        });
        self.use_current = false;
        Ok(())
    }

    /// Returns WouldBlock once a pending rekey passes the retirement deadline.
    pub fn encrypt(&mut self, packet: &[u8], now: Instant) -> io::Result<Vec<u8>> {
        if self.pending_expired(now) {
            return Err(io::Error::new(
                io::ErrorKind::WouldBlock,
                "waiting for the next OpenVPN data key",
            ));
        }
        self.expire_retiring(now);
        if !self.use_current
            && let Some(old) = &mut self.retiring
            && now <= old.transition.promote_at
        {
            return old.channel.encrypt(packet);
        }
        self.use_current = true;
        self.current.encrypt(packet)
    }

    pub fn decrypt(&mut self, packet: &[u8], now: Instant) -> io::Result<Vec<u8>> {
        if self.pending_expired(now) {
            return Err(invalid(
                "OpenVPN data packet received after the pending retirement deadline",
            ));
        }
        self.expire_retiring(now);
        if !is_data_packet(packet) {
            return Err(invalid("not an OpenVPN data packet"));
        }
        let id = packet[0] & KEY_ID_MASK;
        if id == self.current.key_id() {
            let plaintext = self.current.decrypt(packet)?;
            self.use_current = true;
            return Ok(plaintext);
        }
        if let Some(old) = &mut self.retiring
            && id == old.channel.key_id()
        {
            return old.channel.decrypt(packet);
        }
        Err(invalid(
            "OpenVPN data packet with unknown or expired key ID",
        ))
    }

    fn transition_at(&self, accepted_at: Instant) -> io::Result<Transition> {
        let deadline = |window| {
            accepted_at.checked_add(window).ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "OpenVPN transition exceeds the clock range",
                )
            })
        };
        Ok(Transition {
            retire_at: deadline(self.transition_window)?,
            promote_at: deadline(AUTH_SELECTION_WINDOW)?,
        })
    }

    fn pending_expired(&self, now: Instant) -> bool {
        self.pending
            .as_ref()
            .is_some_and(|transition| now > transition.retire_at)
    }

    fn expire_retiring(&mut self, now: Instant) {
        self.retiring.take_if(|old| now > old.transition.retire_at);
    }
}
