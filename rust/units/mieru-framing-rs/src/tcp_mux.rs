//! Input dispatch for one already authenticated ordinary TCP carrier.
//!
//! The carrier owns its record reader and writer. Its session dispatcher owns
//! receive ordering and liveness for each logical session on that carrier.

use std::collections::HashMap;
use std::collections::hash_map::Entry;
use std::io;

use crate::tcp_carrier::Record;
use crate::tcp_metadata::{DataDirection, SegmentKind, SessionControl};

#[derive(Default)]
pub struct ServerSessions {
    sessions: HashMap<u32, SessionState>,
}

enum SessionState {
    Live { next_receive: u32 },
    Closed,
}

#[derive(Debug, PartialEq, Eq)]
pub enum SessionInput {
    Open {
        id: u32,
        payload: Vec<u8>,
    },
    Data {
        id: u32,
        payload: Vec<u8>,
    },
    Close {
        id: u32,
        control: SessionControl,
        status: u8,
    },
    /// The carrier can respond to an unregistered session using this sequence.
    UnregisteredData {
        id: u32,
        sequence: u32,
    },
}

impl ServerSessions {
    /// Routes an authenticated client record to its logical session. An
    /// application acts only on the returned event for its own session ID.
    pub fn dispatch(&mut self, record: Record) -> io::Result<Option<SessionInput>> {
        let metadata = record.metadata;
        let id = metadata.session_id;
        match metadata.kind {
            SegmentKind::Session {
                control: SessionControl::OpenRequest,
                status: 0,
            } if id != 0 && metadata.sequence == 0 => {
                let Entry::Vacant(session) = self.sessions.entry(id) else {
                    return Ok(None);
                };
                session.insert(SessionState::Live { next_receive: 1 });
                Ok(Some(SessionInput::Open {
                    id,
                    payload: record.payload,
                }))
            }
            SegmentKind::Data {
                direction: DataDirection::ClientToServer,
                acknowledged_before,
                ..
            } => match self.sessions.get_mut(&id) {
                Some(SessionState::Live { next_receive }) => {
                    if metadata.sequence != *next_receive {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            format!("unexpected Mieru data sequence for session {id}"),
                        ));
                    }
                    *next_receive = next_receive.wrapping_add(1);
                    Ok(Some(SessionInput::Data {
                        id,
                        payload: record.payload,
                    }))
                }
                Some(SessionState::Closed) => Ok(None),
                None => Ok(Some(SessionInput::UnregisteredData {
                    id,
                    sequence: acknowledged_before,
                })),
            },
            SegmentKind::Session {
                control: control @ (SessionControl::CloseRequest | SessionControl::CloseResponse),
                status,
            } if record.payload.is_empty() => {
                let Some(session @ SessionState::Live { .. }) = self.sessions.get_mut(&id) else {
                    return Ok(None);
                };
                *session = SessionState::Closed;
                Ok(Some(SessionInput::Close {
                    id,
                    control,
                    status,
                }))
            }
            _ => Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid Mieru TCP session record for the server",
            )),
        }
    }

    pub fn active_count(&self) -> usize {
        self.sessions
            .values()
            .filter(|state| matches!(state, SessionState::Live { .. }))
            .count()
    }

    /// Removes closed entries after the carrier has completed their cleanup.
    pub fn reap_closed(&mut self) -> usize {
        let registered = self.sessions.len();
        self.sessions
            .retain(|_, state| matches!(state, SessionState::Live { .. }));
        registered - self.sessions.len()
    }
}
