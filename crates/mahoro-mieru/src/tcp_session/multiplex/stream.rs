use std::io;
use std::pin::Pin;
use std::task::{Context, Poll, ready};

use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::mpsc;
use tokio_util::sync::PollSender;

use super::{ApplicationEvent, MAX_DATA, SessionPayload, WorkerEvent};

/// Read and write one logical Mieru session. Shutdown ends local I/O in both
/// directions. The carrier sends the logical close when the handler returns.
pub struct SessionStream {
    input: mpsc::Receiver<Vec<u8>>,
    payload: Vec<u8>,
    offset: usize,
    output: PollSender<WorkerEvent>,
    id: u32,
    generation: u64,
    closed: bool,
}

impl SessionStream {
    pub(super) fn new(payload: SessionPayload) -> Self {
        Self {
            input: payload.incoming,
            payload: payload.initial,
            offset: 0,
            output: PollSender::new(payload.events.events),
            id: payload.events.id,
            generation: payload.events.generation,
            closed: false,
        }
    }
}

impl AsyncRead for SessionStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        output: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if self.closed || output.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        while self.offset == self.payload.len() {
            let Some(payload) = ready!(self.input.poll_recv(cx)) else {
                return Poll::Ready(Ok(()));
            };
            self.payload = payload;
            self.offset = 0;
        }
        let count = output.remaining().min(self.payload.len() - self.offset);
        output.put_slice(&self.payload[self.offset..self.offset + count]);
        self.offset += count;
        Poll::Ready(Ok(()))
    }
}

impl AsyncWrite for SessionStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        input: &[u8],
    ) -> Poll<io::Result<usize>> {
        if input.is_empty() {
            return Poll::Ready(Ok(0));
        }
        ready!(self.output.poll_reserve(cx)).map_err(|_| io::ErrorKind::BrokenPipe)?;
        let count = input.len().min(MAX_DATA);
        let message = WorkerEvent {
            id: self.id,
            generation: self.generation,
            event: ApplicationEvent::Data(input[..count].to_vec()),
        };
        self.output
            .send_item(message)
            .map_err(|_| io::ErrorKind::BrokenPipe)?;
        Poll::Ready(Ok(count))
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.closed = true;
        self.input.close();
        self.output.abort_send();
        self.output.close();
        Poll::Ready(Ok(()))
    }
}
