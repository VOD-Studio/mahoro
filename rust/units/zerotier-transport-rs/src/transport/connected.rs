// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

use std::io;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use tokio::time::{Instant, sleep_until};

use super::{Inner, Peer, Socket};
use crate::{ANY_LOCAL_SOCKET, LogLevel, MAX_PACKET_SIZE, lock};

const IDLE_TIMEOUT: Duration = Duration::from_secs(300);
const MAX_PEERS: usize = 1024;

impl Inner {
    pub(super) async fn send_connected(
        self: &Arc<Self>,
        remote: SocketAddr,
        packet: &[u8],
    ) -> io::Result<()> {
        let socket = self.connected(remote).await?;
        if let Err(err) = socket.send(packet, remote).await {
            self.remove_peer(remote, &socket);
            return Err(err);
        }
        Ok(())
    }

    async fn connected(self: &Arc<Self>, remote: SocketAddr) -> io::Result<Arc<Socket>> {
        {
            let mut state = lock(&self.state);
            state.active()?;
            if let Some(peer) = state.peers.get_mut(&remote) {
                peer.last_used = Instant::now();
                return Ok(peer.socket.clone());
            }
        }
        let io = self.cancellable(self.dialer.connect_udp(remote)).await?;
        let socket = self.socket(io);
        let mut state = lock(&self.state);
        state.active()?;
        if let Some(peer) = state.peers.get(&remote) {
            return Ok(peer.socket.clone());
        }
        let mut evicted = None;
        if state.peers.len() >= MAX_PEERS
            && let Some((&oldest, _)) = state.peers.iter().min_by_key(|(_, peer)| peer.last_used)
        {
            evicted = state.peers.remove(&oldest);
        }
        state.peers.insert(
            remote,
            Peer {
                socket: socket.clone(),
                last_used: Instant::now(),
            },
        );
        self.workers
            .spawn(self.clone().read_connected(remote, socket.clone()));
        drop(state);
        if let Some(old) = evicted {
            old.socket.stop.cancel();
        }
        Ok(socket)
    }

    fn remove_peer(&self, remote: SocketAddr, socket: &Arc<Socket>) -> bool {
        let mut state = lock(&self.state);
        if state
            .peers
            .get(&remote)
            .is_some_and(|p| Arc::ptr_eq(&p.socket, socket))
        {
            state.peers.remove(&remote);
            drop(state);
            socket.stop.cancel();
            true
        } else {
            false
        }
    }

    // Keep a pending datagram read alive when a send extends its deadline.
    // Cancelling a read mid-frame could desynchronise a proxy-backed dialer.
    async fn wait_idle(&self, remote: SocketAddr, socket: &Arc<Socket>) {
        loop {
            let deadline = {
                let mut state = lock(&self.state);
                let Some(peer) = state.peers.get(&remote) else {
                    return;
                };
                if !Arc::ptr_eq(&peer.socket, socket) {
                    return;
                }
                let deadline = peer.last_used + IDLE_TIMEOUT;
                if deadline <= Instant::now() {
                    state.peers.remove(&remote);
                    return;
                }
                deadline
            };
            sleep_until(deadline).await;
        }
    }

    async fn read_connected(self: Arc<Self>, remote: SocketAddr, socket: Arc<Socket>) {
        let mut buffer = vec![0; MAX_PACKET_SIZE];
        let idle = self.wait_idle(remote, &socket);
        tokio::pin!(idle);
        loop {
            let result = tokio::select! {
                biased;
                ()=socket.stop.cancelled()=>return,
                ()=&mut idle=>{
                    socket.stop.cancel();
                    self.log(LogLevel::Debug,format_args!("wire receive from {remote}: i/o timeout"));
                    return;
                }
                result=socket.io.recv_from(&mut buffer)=>result,
            };
            let n = match result {
                Ok((n, _)) if n <= buffer.len() => n,
                result => {
                    let err = result
                        .err()
                        .unwrap_or_else(|| io::Error::other("invalid packet size"));
                    if self.remove_peer(remote, &socket) && !self.stop.is_cancelled() {
                        self.log(
                            LogLevel::Debug,
                            format_args!("wire receive from {remote}: {err}"),
                        );
                    }
                    return;
                }
            };
            let received = Instant::now();
            let node = {
                let mut state = lock(&self.state);
                let Some(peer) = state.peers.get_mut(&remote) else {
                    return;
                };
                if !Arc::ptr_eq(&peer.socket, &socket) {
                    return;
                }
                peer.last_used = received;
                state.node.clone()
            };
            let Some(node) = node else {
                return;
            };
            self.note_direct(remote, n, received.into_std());
            self.process(
                node.as_ref(),
                ANY_LOCAL_SOCKET,
                remote,
                &buffer[..n],
                received.into_std(),
            )
            .await;
        }
    }
}
