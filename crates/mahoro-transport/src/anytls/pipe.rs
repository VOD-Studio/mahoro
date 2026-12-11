use std::sync::Arc;
use std::task::{Context, Poll, ready};

use bytes::{Buf, Bytes};
use tokio::io::ReadBuf;
use tokio::sync::{Notify, mpsc};

pub(super) struct Reader {
    frames: mpsc::Receiver<Bytes>,
    remaining: Bytes,
    consumed: Arc<Notify>,
}

#[derive(Clone)]
pub(super) struct Writer {
    frames: mpsc::Sender<Bytes>,
    consumed: Arc<Notify>,
}

pub(super) fn pipe() -> (Reader, Writer) {
    let (writer, reader) = mpsc::channel(1);
    let consumed = Arc::new(Notify::new());
    (
        Reader {
            frames: reader,
            remaining: Bytes::new(),
            consumed: consumed.clone(),
        },
        Writer {
            frames: writer,
            consumed,
        },
    )
}

impl Reader {
    pub(super) fn is_closed(&self) -> bool {
        self.frames.is_closed()
    }

    pub(super) fn poll_read(
        &mut self,
        cx: &mut Context<'_>,
        output: &mut ReadBuf<'_>,
    ) -> Poll<usize> {
        if self.remaining.is_empty() {
            let Some(data) = ready!(self.frames.poll_recv(cx)) else {
                return Poll::Ready(0);
            };
            self.remaining = data;
        }
        let count = output.remaining().min(self.remaining.len());
        output.put_slice(&self.remaining[..count]);
        self.remaining.advance(count);
        if self.remaining.is_empty() {
            self.consumed.notify_one();
        }
        Poll::Ready(count)
    }
}

impl Writer {
    /// Called serially by the carrier reader. A DATA frame remains pending until the
    /// stream reads its last byte, or the application closes the read side.
    pub(super) async fn deliver(&self, data: Bytes) {
        if self.frames.send(data).await.is_ok() {
            tokio::select! {
                () = self.consumed.notified() => {}
                () = self.frames.closed() => {}
            }
        }
    }
}
