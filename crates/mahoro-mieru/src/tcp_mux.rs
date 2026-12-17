//! Session state for one already authenticated ordinary TCP carrier.
//!
//! The carrier owns its record reader and writer. Its session table owns
//! ordering in both directions and liveness for each logical session.

use std::collections::HashMap;
use std::collections::hash_map::Entry;
use std::io;

use crate::tcp_carrier::Record;
use crate::tcp_metadata::{DataDirection, SegmentKind, SessionControl, TcpMetadata};

#[derive(Default)]
pub struct ServerSessions {
    sessions: HashMap<u32, SessionState>,
}

struct SessionState {
    receive: ReceiveState,
    next_send: u32,
    send: SendState,
}

enum ReceiveState {
    Live { next_receive: u32 },
    PeerCloseRequested,
    Closed,
}

#[derive(Clone, Copy)]
enum SendState {
    Opening,
    Open,
    CloseResponseSent,
    Closed,
}

pub enum SessionOutput {
    OpenResponse,
    Data {
        payload_len: u16,
        receive_window: u16,
    },
    CloseResponse,
    CloseRequest,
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
                session.insert(SessionState {
                    receive: ReceiveState::Live { next_receive: 1 },
                    next_send: 0,
                    send: SendState::Opening,
                });
                Ok(Some(SessionInput::Open {
                    id,
                    payload: record.payload,
                }))
            }
            SegmentKind::Data {
                direction: DataDirection::ClientToServer,
                acknowledged_before,
                ..
            } => match self
                .sessions
                .get_mut(&id)
                .map(|session| &mut session.receive)
            {
                Some(ReceiveState::Live { next_receive }) => {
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
                Some(ReceiveState::Closed | ReceiveState::PeerCloseRequested) => Ok(None),
                None => Ok(Some(SessionInput::UnregisteredData {
                    id,
                    sequence: acknowledged_before,
                })),
            },
            SegmentKind::Session {
                control: control @ (SessionControl::CloseRequest | SessionControl::CloseResponse),
                status,
            } if record.payload.is_empty() => {
                let Some(receive @ ReceiveState::Live { .. }) = self
                    .sessions
                    .get_mut(&id)
                    .map(|session| &mut session.receive)
                else {
                    return Ok(None);
                };
                *receive = match control {
                    SessionControl::CloseRequest => ReceiveState::PeerCloseRequested,
                    _ => ReceiveState::Closed,
                };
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

    /// Allocates the next record for a logical session. The caller sends it
    /// through the carrier's writer in the order it obtained the metadata.
    pub fn prepare_output(
        &mut self,
        id: u32,
        minute: u32,
        output: SessionOutput,
    ) -> io::Result<TcpMetadata> {
        let session = self.sessions.get_mut(&id).ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::NotFound,
                "Mieru output session is unregistered",
            )
        })?;
        let (kind, payload_len, next) = match (session.send, output) {
            (SendState::Opening, SessionOutput::OpenResponse) => {
                (control(SessionControl::OpenResponse), 0, SendState::Open)
            }
            (
                SendState::Open,
                SessionOutput::Data {
                    payload_len,
                    receive_window,
                },
            ) if matches!(session.receive, ReceiveState::Live { .. }) => (
                SegmentKind::Data {
                    direction: DataDirection::ServerToClient,
                    acknowledged_before: 0,
                    receive_window,
                    fragment: 0,
                    prefix_padding: 0,
                },
                payload_len,
                SendState::Open,
            ),
            (SendState::Open, SessionOutput::CloseResponse)
                if matches!(session.receive, ReceiveState::PeerCloseRequested) =>
            {
                (
                    control(SessionControl::CloseResponse),
                    0,
                    SendState::CloseResponseSent,
                )
            }
            (SendState::Open | SendState::CloseResponseSent, SessionOutput::CloseRequest)
                if matches!(session.receive, ReceiveState::Live { .. })
                    || matches!(session.send, SendState::CloseResponseSent) =>
            {
                session.receive = ReceiveState::Closed;
                (control(SessionControl::CloseRequest), 0, SendState::Closed)
            }
            _ => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "invalid Mieru session output for the current state",
                ));
            }
        };
        let sequence = session.next_send;
        session.next_send = sequence.wrapping_add(1);
        session.send = next;
        Ok(TcpMetadata {
            minute,
            session_id: id,
            sequence,
            payload_len,
            suffix_padding: 0,
            kind,
        })
    }

    pub fn active_count(&self) -> usize {
        self.sessions
            .values()
            .filter(|session| matches!(session.receive, ReceiveState::Live { .. }))
            .count()
    }

    /// Removes closed entries after the carrier has completed their cleanup.
    pub fn reap_closed(&mut self) -> usize {
        let registered = self.sessions.len();
        self.sessions
            .retain(|_, session| matches!(session.receive, ReceiveState::Live { .. }));
        registered - self.sessions.len()
    }
}

fn control(control: SessionControl) -> SegmentKind {
    SegmentKind::Session { control, status: 0 }
}
