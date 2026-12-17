// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

use std::collections::VecDeque;
use std::io;
use std::net::SocketAddr;
use std::sync::Mutex;
use std::time::Duration;

use bytes::Bytes;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::sync::Notify;
use tokio::time::timeout;
use tokio_util::sync::CancellationToken;

use super::{FRAGMENT_HEADER_SIZE, Record, encode_packet, hello_record, read_record, write_record};
use crate::{Stream, lock};

pub const IDLE_TIMEOUT: Duration = Duration::from_secs(60);
pub const MAX_QUEUED_BYTES: usize = 64 * 1024;
const WRITE_TIMEOUT: Duration = Duration::from_secs(10);
const QUEUE_CAPACITY: usize = MAX_QUEUED_BYTES / (12 + FRAGMENT_HEADER_SIZE + 1) + 1;
const CLOSED: &str = "ZeroTier TCP fallback session is closed";
const FULL: &str = "ZeroTier TCP fallback write queue is full";
const RUNNING: &str = "ZeroTier TCP fallback session is already running";

#[derive(Default)]
struct State {
    stream: Option<Box<dyn Stream>>,
    queue: VecDeque<Vec<u8>>,
    queued: usize,
    running: bool,
    cause: Option<(io::ErrorKind, String)>,
}

/// One established TCP relay socket. Enqueueing is synchronous even when
/// the relay stops reading. Only `run` takes ownership of the stream.
pub struct Session {
    state: Mutex<State>,
    ready: Notify,
    done: CancellationToken,
}

impl Session {
    pub async fn new(mut stream: Box<dyn Stream>) -> io::Result<Self> {
        timeout(WRITE_TIMEOUT, write_record(&mut stream, &hello_record())).await??;
        Ok(Self {
            state: Mutex::new(State {
                stream: Some(stream),
                ..State::default()
            }),
            ready: Notify::new(),
            done: CancellationToken::new(),
        })
    }

    pub fn send(&self, remote: SocketAddr, packet: &[u8]) -> io::Result<()> {
        let record = encode_packet(remote, packet)?;
        let mut state = lock(&self.state);
        if self.done.is_cancelled() {
            return Err(io::Error::new(io::ErrorKind::NotConnected, CLOSED));
        }
        if state.queued + record.len() > MAX_QUEUED_BYTES || state.queue.len() >= QUEUE_CAPACITY {
            return Err(io::Error::new(io::ErrorKind::WouldBlock, FULL));
        }
        state.queued += record.len();
        state.queue.push_back(record);
        drop(state);
        self.ready.notify_one();
        Ok(())
    }

    pub async fn run<F, Fut>(&self, handler: F) -> io::Result<()>
    where
        F: FnMut(SocketAddr, Bytes) -> Fut,
        Fut: Future<Output = io::Result<()>>,
    {
        let stream = {
            let mut state = lock(&self.state);
            if state.running {
                return Err(io::Error::new(io::ErrorKind::AlreadyExists, RUNNING));
            }
            let stream = state
                .stream
                .take()
                .ok_or_else(|| io::Error::new(io::ErrorKind::NotConnected, CLOSED))?;
            state.running = true;
            stream
        };
        let _guard = RunGuard(self);
        let (reader, writer) = tokio::io::split(stream);
        // A close interrupts either socket operation but allows the consumer
        // to finish an in-flight callback before the owning transport waits.
        tokio::join!(
            async {
                self.stop(self.read(reader, handler).await.err());
            },
            async {
                self.stop(self.write(writer).await.err());
            },
        );
        self.result()
    }

    async fn read<R, F, Fut>(&self, mut reader: R, mut handler: F) -> io::Result<()>
    where
        R: AsyncRead + Unpin,
        F: FnMut(SocketAddr, Bytes) -> Fut,
        Fut: Future<Output = io::Result<()>>,
    {
        loop {
            let record = tokio::select! {
                biased;
                ()=self.done.cancelled()=>return Ok(()),
                result=timeout(IDLE_TIMEOUT,read_record(&mut reader))=>result??,
            };
            if let Record::Packet {
                remote: Some(remote),
                packet,
            } = record
            {
                handler(remote, packet).await?;
            }
        }
    }

    async fn write<W: AsyncWrite + Unpin>(&self, mut writer: W) -> io::Result<()> {
        loop {
            let record = lock(&self.state).queue.pop_front();
            if let Some(record) = record {
                tokio::select! {
                    biased;
                    ()=self.done.cancelled()=>return Ok(()),
                    result=timeout(WRITE_TIMEOUT,write_record(&mut writer,&record))=>result??,
                }
                // Count an in-flight write towards the byte limit.
                lock(&self.state).queued -= record.len();
            } else {
                tokio::select! {
                    ()=self.done.cancelled()=>return Ok(()),
                    ()=self.ready.notified()=>{},
                }
            }
        }
    }

    /// Stop once, retaining the first error for subsequent close calls.
    pub fn close(&self) -> io::Result<()> {
        self.stop(None);
        self.result()
    }

    fn stop(&self, cause: Option<io::Error>) {
        let mut state = lock(&self.state);
        if state.cause.is_none() {
            state.cause = cause.map(|e| (e.kind(), e.to_string()));
        }
        self.done.cancel();
        state.queue.clear();
        let stream = state.stream.take();
        drop(state);
        drop(stream);
    }

    fn result(&self) -> io::Result<()> {
        match &lock(&self.state).cause {
            Some((kind, message)) => Err(io::Error::new(*kind, message.clone())),
            None => Ok(()),
        }
    }
}

// Cancelling the future must not leave a live queue without a reader.
struct RunGuard<'a>(&'a Session);
impl Drop for RunGuard<'_> {
    fn drop(&mut self) {
        self.0.stop(None);
    }
}
