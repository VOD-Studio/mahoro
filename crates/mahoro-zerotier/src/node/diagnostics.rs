// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Deliver diagnostics through the normal authenticated peer connection.

use super::*;
use crate::trace::{self, Message};

/// Keep the original error visible to callers while suppressing a duplicate
/// invalid-packet record when a more specific reason was already reported.
pub(super) enum Rejection {
    Invalid(String),
    Reported(String),
}
pub(super) type IncomingResult<T = ()> = std::result::Result<T, Rejection>;

impl From<String> for Rejection {
    fn from(error: String) -> Self {
        Self::Invalid(error)
    }
}
impl From<&str> for Rejection {
    fn from(error: &str) -> Self {
        Self::Invalid(error.to_owned())
    }
}

impl Node {
    pub(super) fn trace_messages(&mut self, messages: Vec<Message>) {
        for message in messages {
            let target = message.target;
            if self.lookup(target) {
                if let Ok(packet) = message.packet(self.address()) {
                    let _ = self.send(packet, None);
                }
            } else if self.trace.queue(message, self.now) {
                self.query(target);
            }
        }
    }

    pub(super) fn retry_traces(&mut self, address: Option<u64>) {
        if let Some(address) = address {
            let messages = self.trace.take(address, self.now);
            self.trace_messages(messages);
            return;
        }
        self.trace.expire(self.now);
        for target in self.trace.pending_targets().collect::<Vec<_>>() {
            if self.lookup(target) {
                let messages = self.trace.take(target, self.now);
                self.trace_messages(messages);
            } else {
                self.query(target);
            }
        }
    }

    pub(super) fn deliver_trace(&mut self, packet: &Packet) {
        if self.options.receive_remote_traces {
            for record in trace::records(packet.payload()) {
                self.actions.push_back(Event::RemoteTrace {
                    origin: packet.source(),
                    data: record.to_vec(),
                });
            }
        }
    }

    pub(super) fn reject_auth(
        &mut self,
        path: PathKey,
        packet: &Packet,
        reason: &str,
        error: String,
    ) -> Rejection {
        self.trace_messages(self.trace.authentication_failure(path, packet, reason));
        Rejection::Reported(error)
    }

    pub(super) fn reject_hello(
        &mut self,
        path: PathKey,
        packet: &Packet,
        reason: &str,
        error: String,
    ) -> Rejection {
        self.trace_messages(self.trace.dropped_hello(path, packet, reason));
        Rejection::Reported(error)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn discovery_releases_queued_diagnostics_on_an_authenticated_path() {
        let mut node = Node::new(Options::default()).unwrap();
        let peer = Identity::generate().unwrap();
        let address = peer.address;
        let path = PathKey {
            local_socket: 2,
            endpoint: "198.51.100.4:9993".parse().unwrap(),
        };
        let message = Message {
            target: address,
            data: b"test record\0".to_vec(),
        };
        node.trace_messages(vec![message.clone()]);
        assert_eq!(node.trace.pending_targets().collect::<Vec<_>>(), [address]);
        node.learn(peer.public(), false, Version::default())
            .unwrap();
        node.observe(address, path, verb::OK, 42, 0);
        node.retry_queues(Some(address));
        assert!(node.trace.pending_targets().next().is_none());
        let mut delivered = 0;
        while let Some(event) = node.pop_event() {
            if let Event::Send(out, bytes) = event {
                assert_eq!(out, path);
                let mut packet = Packet::parse(bytes).unwrap();
                packet.open(&node.peers[&address].keys, &peer).unwrap();
                packet.uncompress().unwrap();
                assert_eq!(packet.verb(), verb::REMOTE_TRACE);
                assert_eq!(packet.payload(), message.data);
                delivered += 1;
            }
        }
        assert_eq!(delivered, 1);
    }
}
