use std::io;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream, split};
use tokio::sync::mpsc;
use tokio::time::{Instant, sleep_until, timeout};

use super::super::{MAX_DATA, current_minute, invalid_session};
use super::flow::{Flow, Frame};
use super::{PacketIo, send};
use crate::tcp_metadata::SessionControl;
use crate::traffic::TrafficPattern;
use crate::udp_header::HeaderCodec;

const CLOSE_WAIT: Duration = Duration::from_secs(1);

pub(super) struct Worker<IO> {
    pub(super) socket: Arc<IO>,
    pub(super) peer: SocketAddr,
    pub(super) codec: Arc<HeaderCodec>,
    pub(super) profile: Arc<TrafficPattern>,
    pub(super) flow: Flow,
    pub(super) incoming: mpsc::Receiver<Frame>,
}

impl<IO: PacketIo> Worker<IO> {
    pub(super) async fn run(mut self, stream: DuplexStream) {
        let _ = self.pump(stream).await;
        let _ = timeout(CLOSE_WAIT, self.close()).await;
    }

    async fn pump(&mut self, stream: DuplexStream) -> io::Result<()> {
        let (mut source, mut sink) = split(stream);
        let mut chunk = vec![0u8; MAX_DATA];
        let mut output = Vec::new();
        let mut closing = None;
        loop {
            let now = Instant::now();
            if self.flow.closed.is_some() {
                // Allow the application to consume data already present before
                // the close control, including a final partial frame.
                let _ = timeout(CLOSE_WAIT, async {
                    while !self.flow.readable().is_empty() {
                        let data = self.flow.readable();
                        let len = data.len();
                        sink.write_all(data).await?;
                        self.flow.advance(len, Instant::now());
                    }
                    io::Result::Ok(())
                })
                .await;
                return Ok(());
            }
            if closing.is_some_and(|deadline| now >= deadline || self.flow.drained()) {
                return Ok(());
            }
            self.flow
                .output(now, current_minute()?, |metadata, payload, low| {
                    output.push(self.codec.encode_profiled(
                        metadata,
                        payload,
                        &self.profile,
                        low,
                    )?);
                    Ok(())
                })?;
            for wire in output.drain(..) {
                send(self.socket.as_ref(), self.peer, &wire).await?;
            }
            let deadline = self.flow.deadline();
            let deadline = closing.map_or(deadline, |end| end.min(deadline));
            let readable = self.flow.readable();
            tokio::select! {
                frame = self.incoming.recv() => {
                    let Some(frame) = frame else { return Ok(()) };
                    self.flow.input(frame, Instant::now())?;
                }
                count = source.read(&mut chunk), if closing.is_none() && self.flow.can_queue() => {
                    let n = count?;
                    if n == 0 {
                        closing = Some(Instant::now() + CLOSE_WAIT);
                    } else {
                        self.flow.queue_data(&chunk[..n]);
                    }
                }
                count = sink.write(readable), if !readable.is_empty() => {
                    let n = count?;
                    if n == 0 {
                        return Err(io::ErrorKind::WriteZero.into());
                    }
                    self.flow.advance(n, Instant::now());
                }
                _ = sleep_until(deadline) => {}
            }
        }
    }

    async fn close(&mut self) -> io::Result<()> {
        for control in [SessionControl::CloseResponse, SessionControl::CloseRequest] {
            if control == SessionControl::CloseResponse
                && self.flow.closed != Some(SessionControl::CloseRequest)
            {
                continue;
            }
            let metadata = self.flow.close(current_minute()?, control);
            let wire = self
                .codec
                .encode_profiled(metadata, &[], &self.profile, false)?;
            send(self.socket.as_ref(), self.peer, &wire).await?;
        }
        Ok(())
    }
}

/// Consume exactly one SOCKS command or response on a logical stream. In
/// no-wait mode application bytes can immediately follow the address.
pub(super) async fn read_socks<T>(
    stream: &mut DuplexStream,
    decode: impl FnOnce(&[u8]) -> io::Result<Option<(T, usize)>>,
) -> io::Result<T> {
    let mut header = [0u8; 3 + 1 + 1 + 255 + 2];
    stream.read_exact(&mut header[..4]).await?;
    let (start, end) = match header[3] {
        1 => (4, 10),
        3 => {
            stream.read_exact(&mut header[4..5]).await?;
            (5, 7 + usize::from(header[4]))
        }
        4 => (4, 22),
        _ => return Err(invalid_session()),
    };
    stream.read_exact(&mut header[start..end]).await?;
    let (value, consumed) = decode(&header[..end])?.ok_or_else(invalid_session)?;
    if consumed != end {
        return Err(invalid_session());
    }
    Ok(value)
}
