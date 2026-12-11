use std::future::Future;
use std::io;
use std::pin::Pin;
use std::sync::atomic::Ordering::Relaxed;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, ready};

use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::runtime::Handle;
use tokio::sync::{mpsc, oneshot};
use tokio::time::timeout;
use tokio_util::sync::PollSender;

use super::{
    ClientInner, DATA, FIN, HEADER_LEN, MAX_PAYLOAD, Outgoing, Peer, SYN_ACK, Session,
    WRITE_TIMEOUT, append_frame, broken_pipe, frame, pool::Lease,
};
use crate::anytls::pipe::Reader;

/// One logical stream of an authenticated AnyTLS session.
pub struct Stream {
    id: u32,
    session: Arc<Session>,
    client: Option<Arc<ClientInner>>,
    input: Option<Reader>,
    error: Arc<Mutex<Option<String>>>,
    output: PollSender<Outgoing>,
    flush: Option<oneshot::Receiver<()>>,
    closing_lease: Option<Lease>,
    dirty: bool,
    reported: bool,
    pub(super) opened: bool,
}

impl Stream {
    pub(super) fn new(
        id: u32,
        session: Arc<Session>,
        input: Reader,
        error: Arc<Mutex<Option<String>>>,
        client: Option<Arc<ClientInner>>,
    ) -> Self {
        Self {
            id,
            opened: client.is_none(),
            output: PollSender::new(session.outgoing.clone()),
            session,
            input: Some(input),
            error,
            client,
            flush: None,
            closing_lease: None,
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

    pub(super) fn attach_lease(&mut self, lease: Lease) {
        let mut peers = self.session.peers.lock().unwrap();
        if let Some(peer) = peers.get_mut(&self.id)
            && Arc::ptr_eq(&peer.error, &self.error)
        {
            peer.lease = Some(lease);
        }
    }

    fn remove_peer(&self) -> Option<Peer> {
        let mut peers = self.session.peers.lock().unwrap();
        if peers
            .get(&self.id)
            .is_some_and(|peer| Arc::ptr_eq(&peer.error, &self.error))
        {
            peers.remove(&self.id)
        } else {
            None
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
        if !self.session.closed.is_cancelled()
            && let Some(input) = &mut self.input
            && ready!(input.poll_read(cx, output)) != 0
        {
            return Poll::Ready(Ok(()));
        }
        if let Some(error) = self.error.lock().unwrap().as_ref() {
            return Poll::Ready(Err(io::Error::other(error.clone())));
        }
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
        if !self.opened || self.input.as_ref().is_none_or(Reader::is_closed) {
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
            // Release the carrier reader before waiting for space in the outgoing queue.
            // A pending shutdown already took the input on its first poll.
            if self.input.take().is_none_or(|input| !input.is_closed()) {
                ready!(self.output.poll_reserve(cx)).map_err(broken_pipe)?;
                if let Some(mut peer) = self.remove_peer() {
                    self.closing_lease = peer.lease.take();
                    let end = frame(FIN, self.id, &[])?;
                    let sent = self.output.send_item(Outgoing::Record(end));
                    if sent.is_err() {
                        self.session.closed.cancel();
                    }
                    drop(peer);
                    sent.map_err(broken_pipe)?;
                    self.dirty = true;
                } else {
                    self.output.abort_send();
                }
            }
            self.opened = false;
        }
        let result = ready!(self.as_mut().poll_flush(cx));
        if result.is_err() {
            self.session.closed.cancel();
        }
        self.closing_lease.take();
        Poll::Ready(result)
    }
}

impl Drop for Stream {
    fn drop(&mut self) {
        self.input = None;
        let Some(peer) = self.remove_peer() else {
            return;
        };
        if !self.opened {
            return;
        }
        let Ok(end) = frame(FIN, self.id, &[]) else {
            return;
        };
        match self.session.outgoing.try_send(Outgoing::Record(end)) {
            Ok(()) => {}
            Err(mpsc::error::TrySendError::Full(record)) => {
                if let Ok(runtime) = Handle::try_current() {
                    let output = self.session.outgoing.clone();
                    let closed = self.session.closed.clone();
                    // Keep the lease until FIN is queued, even when this drop
                    // has to wait for writer capacity on another task.
                    runtime.spawn(async move {
                        if !matches!(
                            timeout(WRITE_TIMEOUT, output.send(record)).await,
                            Ok(Ok(()))
                        ) {
                            closed.cancel();
                        }
                        drop(peer);
                    });
                } else {
                    self.session.closed.cancel();
                }
            }
            Err(mpsc::error::TrySendError::Closed(_)) => self.session.closed.cancel(),
        }
    }
}
