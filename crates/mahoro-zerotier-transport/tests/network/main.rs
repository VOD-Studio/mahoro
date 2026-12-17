// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

use std::io;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Instant;

use async_trait::async_trait;
use mahoro_zerotier_transport::Node;
use tokio::sync::mpsc;

mod live;
mod maintenance;
mod reference;

type Packet = (i64, SocketAddr, Vec<u8>);

struct Receiver {
    online: AtomicBool,
    output: mpsc::UnboundedSender<Packet>,
}

fn receiver() -> (Arc<Receiver>, mpsc::UnboundedReceiver<Packet>) {
    let (output, input) = mpsc::unbounded_channel();
    (
        Arc::new(Receiver {
            online: AtomicBool::new(false),
            output,
        }),
        input,
    )
}

#[async_trait]
impl Node for Receiver {
    fn online(&self) -> bool {
        self.online.load(Ordering::Relaxed)
    }
    async fn process_wire_packet(
        &self,
        id: i64,
        remote: SocketAddr,
        packet: &[u8],
        _now: Instant,
    ) -> io::Result<()> {
        self.output.send((id, remote, packet.to_vec())).unwrap();
        Ok(())
    }
}
