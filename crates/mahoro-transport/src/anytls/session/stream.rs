use std::future::Future;
use std::io;
use std::pin::Pin;
use std::sync::atomic::Ordering::Relaxed;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, ready};

use bytes::{Buf, Bytes};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::runtime::Handle;
use tokio::sync::{mpsc, oneshot};
use tokio::time::timeout;
use tokio_util::sync::PollSender;

use super::{
    ClientInner, DATA, FIN, HEADER_LEN, MAX_PAYLOAD, Outgoing, SYN_ACK, Session, WRITE_TIMEOUT,
    append_frame, broken_pipe, frame,
};

/// One logical stream of an authenticated AnyTLS session.
pub struct Stream {
    id: u32,
    session: Arc<Session>,
    client: Option<Arc<ClientInner>>,
    input: mpsc::Receiver<Bytes>,
    current: Bytes,
    error: Arc<Mutex<Option<String>>>,
    output: PollSender<Outgoing>,
    flush: Option<oneshot::Receiver<()>>,
    dirty: bool,
    reported: bool,
    pub(super) opened: bool,
}

impl Stream {
    pub(super) fn new(
        id: u32,
        session: Arc<Session>,
        input: mpsc::Receiver<Bytes>,
        error: Arc<Mutex<Option<String>>>,
        client: Option<Arc<ClientInner>>,
    ) -> Self {
        Self {
            id,
            opened: client.is_none(),
            output: PollSender::new(session.outgoing.clone()),
            session,
            input,
            current: Bytes::new(),
            error,
            client,
            flush: None,
            dirty: false,
            reported: false,
        }
    }

    /// Reports the result of opening the server-side relay to a v2 client.
    pub async fn report_open(&mut self, result: io::Result<()>) -> io::Result<()> {
        if self.reported || self.client.is_some() {
            return Ok(());
        }
        self.reported = true;
        if self.session.version.load(Relaxed) >= 2 {
            let message = result.err().map_or_else(String::new, |err| err.to_string());
            self.session
                .control(SYN_ACK, self.id, message.as_bytes())
                .await?;
        }
        Ok(())
    }

    fn remove_peer(&self) -> bool {
        let mut peers = self.session.peers.lock().unwrap();
        if peers
            .get(&self.id)
            .is_some_and(|peer| Arc::ptr_eq(&peer.error, &self.error))
        {
            peers.remove(&self.id);
            true
        } else {
            false
        }
    }
}

impl AsyncRead for Stream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        output: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if output.remaining() == 0 || !self.opened {
            return Poll::Ready(Ok(()));
        }
        if self.current.is_empty() {
            let Some(data) = ready!(self.input.poll_recv(cx)) else {
                if let Some(error) = self.error.lock().unwrap().as_ref() {
                    return Poll::Ready(Err(io::Error::other(error.clone())));
                }
                return Poll::Ready(Ok(()));
            };
            self.current = data;
        }
        let count = output.remaining().min(self.current.len());
        output.put_slice(&self.current[..count]);
        self.current.advance(count);
        Poll::Ready(Ok(()))
    }
}

impl AsyncWrite for Stream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        input: &[u8],
    ) -> Poll<io::Result<usize>> {
        if input.is_empty() {
            return Poll::Ready(Ok(0));
        }
        if !self.opened || self.input.is_closed() {
            let error = self.error.lock().unwrap();
            return Poll::Ready(Err(error.as_ref().map_or_else(
                || io::ErrorKind::BrokenPipe.into(),
                |error| io::Error::other(error.clone()),
            )));
        }
        ready!(self.output.poll_reserve(cx)).map_err(broken_pipe)?;
        let mut record =
            Vec::with_capacity(input.len() + input.len().div_ceil(MAX_PAYLOAD) * HEADER_LEN);
        for chunk in input.chunks(MAX_PAYLOAD) {
            append_frame(&mut record, DATA, self.id, chunk)?;
        }
        self.output
            .send_item(Outgoing::Record(record))
            .map_err(broken_pipe)?;
        self.dirty = true;
        Poll::Ready(Ok(input.len()))
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        loop {
            if let Some(ack) = &mut self.flush {
                ready!(Pin::new(ack).poll(cx)).map_err(broken_pipe)?;
                self.flush = None;
            }
            if !self.dirty {
                return Poll::Ready(Ok(()));
            }
            ready!(self.output.poll_reserve(cx)).map_err(broken_pipe)?;
            let (send, receive) = oneshot::channel();
            self.output
                .send_item(Outgoing::Flush(send))
                .map_err(broken_pipe)?;
            self.flush = Some(receive);
            self.dirty = false;
        }
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if self.opened {
            if !self.input.is_closed() {
                ready!(self.output.poll_reserve(cx)).map_err(broken_pipe)?;
                if self.remove_peer() {
                    let end = frame(FIN, self.id, &[])?;
                    self.output
                        .send_item(Outgoing::Record(end))
                        .map_err(broken_pipe)?;
                    self.dirty = true;
                } else {
                    self.output.abort_send();
                }
            }
            self.opened = false;
        }
        self.poll_flush(cx)
    }
}

impl Drop for Stream {
    fn drop(&mut self) {
        if !self.remove_peer() || !self.opened {
            return;
        }
        let Ok(end) = frame(FIN, self.id, &[]) else {
            return;
        };
        if let Err(mpsc::error::TrySendError::Full(record)) =
            self.session.outgoing.try_send(Outgoing::Record(end))
            && let Ok(runtime) = Handle::try_current()
        {
            let output = self.session.outgoing.clone();
            runtime.spawn(async move {
                let _ = timeout(WRITE_TIMEOUT, output.send(record)).await;
            });
        }
    }
}
