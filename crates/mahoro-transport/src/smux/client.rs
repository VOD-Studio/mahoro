use std::io;
use std::num::NonZeroU16;
use std::pin::Pin;
use std::sync::atomic::Ordering::Relaxed;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, ready};
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::runtime::Handle;
use tokio::sync::mpsc;
use tokio::task::JoinSet;
use tokio::time::timeout;
use tokio_util::sync::CancellationToken;

use super::{
    FRAME_QUEUE_SIZE, Outgoing, Peers, SessionOptions, SmuxStream, WindowUpdate, drive_session,
    open_stream, update_channel,
};

const OPEN_TIMEOUT: Duration = Duration::from_secs(30);

/// A reusable SMUX client carrier.
pub struct ClientSession {
    peers: Peers,
    outgoing: mpsc::Sender<Outgoing>,
    updates: Option<mpsc::Sender<WindowUpdate>>,
    next_id: Mutex<u32>,
    options: SessionOptions,
    closed: CancellationToken,
    _driver: JoinSet<()>,
}

impl ClientSession {
    pub(crate) fn start(io: impl AsyncRead + AsyncWrite + Unpin + Send + 'static) -> Arc<Self> {
        Self::start_with_options(io, SessionOptions::default())
    }

    pub(crate) fn start_with_max_frame_size(
        io: impl AsyncRead + AsyncWrite + Unpin + Send + 'static,
        max_frame_size: NonZeroU16,
    ) -> Arc<Self> {
        Self::start_with_options(
            io,
            SessionOptions {
                max_frame_size,
                ..SessionOptions::default()
            },
        )
    }

    pub fn start_with_options(
        io: impl AsyncRead + AsyncWrite + Unpin + Send + 'static,
        options: SessionOptions,
    ) -> Arc<Self> {
        Self::start_with_options_inner(Box::new(io), options)
    }

    fn start_with_options_inner(
        mut io: Box<dyn crate::sing_mux::MuxStream>,
        options: SessionOptions,
    ) -> Arc<Self> {
        let peers = Peers::default();
        let (outgoing, frames) = mpsc::channel(FRAME_QUEUE_SIZE);
        let (updates, update_frames) = update_channel(options.version);
        let mut driver = JoinSet::new();
        let active_peers = peers.clone();
        let closed = CancellationToken::new();
        let driver_closed = closed.clone();
        driver.spawn(async move {
            // sing-mux opens all application streams from the client.
            tokio::select! {
                () = driver_closed.cancelled() => active_peers.lock().unwrap().clear(),
                _ = drive_session(&mut io, frames, update_frames, &active_peers, options, |_| Ok(())) => (),
            }
        });
        Arc::new(Self {
            peers,
            outgoing,
            updates,
            next_id: Mutex::new(1),
            options,
            closed,
            _driver: driver,
        })
    }

    pub fn accepts_new_streams(&self) -> bool {
        !self.closed.is_cancelled()
            && !self.outgoing.is_closed()
            && *self.next_id.lock().unwrap() < u32::MAX
    }

    pub async fn open_stream(self: &Arc<Self>) -> io::Result<ClientStream> {
        if self.closed.is_cancelled() {
            return Err(io::ErrorKind::BrokenPipe.into());
        }
        self.reserve()?.open().await
    }

    pub fn close(&self) {
        self.closed.cancel();
    }

    pub(crate) fn active_streams(&self) -> usize {
        self.peers.lock().unwrap().len()
    }

    pub(crate) fn reserve(self: &Arc<Self>) -> io::Result<ClientStream> {
        let id = {
            let mut next_id = self.next_id.lock().unwrap();
            *next_id = next_id
                .checked_add(2)
                .ok_or_else(|| io::Error::other("smux stream IDs exhausted"))?;
            *next_id
        };
        let stream = open_stream(
            &self.peers,
            &self.outgoing,
            self.updates.as_ref(),
            id,
            self.options,
        )
        .ok_or_else(|| io::Error::other("duplicate smux stream ID"))?;
        Ok(ClientStream {
            stream: Some(stream),
            session: self.clone(),
            opened: false,
        })
    }

    fn send_fin(&self, id: u32) {
        if let Err(mpsc::error::TrySendError::Full(frame)) =
            self.outgoing.try_send(Outgoing::Fin(id))
            && let Ok(runtime) = Handle::try_current()
        {
            let outgoing = self.outgoing.clone();
            runtime.spawn(async move {
                let _ = timeout(OPEN_TIMEOUT, outgoing.send(frame)).await;
            });
        }
    }
}

/// An open SMUX child stream.
pub struct ClientStream {
    stream: Option<SmuxStream>,
    session: Arc<ClientSession>,
    opened: bool,
}

impl ClientStream {
    pub(crate) async fn open(mut self) -> io::Result<Self> {
        timeout(OPEN_TIMEOUT, async {
            let stream = self.stream.as_mut().ok_or(io::ErrorKind::BrokenPipe)?;
            self.session
                .outgoing
                .send(Outgoing::Open(stream.id))
                .await
                .map_err(|_| io::ErrorKind::BrokenPipe)?;
            self.opened = true;
            stream.dirty = true;
            stream.flush().await
        })
        .await??;
        Ok(self)
    }

    fn close(&mut self) {
        let Some(stream) = self.stream.take() else {
            return;
        };
        self.session.peers.lock().unwrap().remove(&stream.id);
        if self.opened && !stream.local_finished.load(Relaxed) {
            self.session.send_fin(stream.id);
        }
    }
}

impl Drop for ClientStream {
    fn drop(&mut self) {
        self.close();
    }
}

impl AsyncRead for ClientStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        output: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        match self.stream.as_mut() {
            Some(stream) => Pin::new(stream).poll_read(cx, output),
            None => Poll::Ready(Ok(())),
        }
    }
}

impl AsyncWrite for ClientStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        match self.stream.as_mut() {
            Some(stream) => Pin::new(stream).poll_write(cx, data),
            None => Poll::Ready(Err(io::ErrorKind::BrokenPipe.into())),
        }
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.stream.as_mut() {
            Some(stream) => Pin::new(stream).poll_flush(cx),
            None => Poll::Ready(Ok(())),
        }
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let Some(stream) = self.stream.as_mut() else {
            return Poll::Ready(Ok(()));
        };
        let result = ready!(Pin::new(stream).poll_shutdown(cx));
        // The Go client closes both halves of a child stream.
        self.close();
        Poll::Ready(result)
    }
}

#[cfg(test)]
mod tests {
    use tokio::io::AsyncReadExt;

    use super::*;
    use crate::smux::{ReceiveBufferLimit, Version};

    #[tokio::test(start_paused = true)]
    async fn v2_zero_consumed_update_reopens_a_full_window_after_wrap() {
        let (io, mut peer) = tokio::io::duplex(128);
        let options = SessionOptions {
            version: Version::V2,
            receive_limit: Some(ReceiveBufferLimit::new(8, 8).unwrap()),
            ..SessionOptions::default()
        };
        let session = ClientSession::start_with_options(io, options);
        let mut child = session.open_stream().await.unwrap();
        let mut syn = [0; 8];
        peer.read_exact(&mut syn).await.unwrap();

        // Loop the child's frames back to it, one window short of 2^32 in both directions.
        let flow = child.stream.as_mut().unwrap().flow.as_mut().unwrap();
        let base = 0u32.wrapping_sub(8);
        flow.written = base;
        flow.consumed = base;
        {
            let mut window = flow.peer.lock().unwrap();
            window.consumed = base;
            window.size = 8;
        }
        let (mut reader, mut writer) = tokio::io::split(child);
        writer.write_all(b"abcdefgh").await.unwrap();
        let mut blocked = tokio::spawn(async move { writer.write_all(b"ijklmnop").await.unwrap() });
        let tick = Duration::from_millis(1);
        assert!(timeout(tick, &mut blocked).await.is_err());

        let mut wire = [0; 16];
        peer.read_exact(&mut wire).await.unwrap();
        peer.write_all(&wire).await.unwrap();
        let mut payload = [0; 8];
        reader.read_exact(&mut payload).await.unwrap();
        assert_eq!(&payload, b"abcdefgh");
        timeout(tick, peer.read_exact(&mut wire))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(wire, [2, 4, 8, 0, 3, 0, 0, 0, 0, 0, 0, 0, 8, 0, 0, 0]);
        peer.write_all(&wire).await.unwrap();
        timeout(tick, blocked).await.unwrap().unwrap();

        // Zero isn't a fresh stream: another update is due only after half a window.
        peer.read_exact(&mut wire).await.unwrap();
        peer.write_all(&wire).await.unwrap();
        assert_eq!(reader.read_u8().await.unwrap(), b'i');
        assert!(timeout(tick, peer.read_u8()).await.is_err());
        reader.read_exact(&mut payload[..3]).await.unwrap();
        timeout(tick, peer.read_exact(&mut wire))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(wire, [2, 4, 8, 0, 3, 0, 0, 0, 4, 0, 0, 0, 8, 0, 0, 0]);
    }

    #[tokio::test]
    async fn opens_odd_streams_and_releases_each_child_independently() {
        let (io, mut peer) = tokio::io::duplex(1024);
        let session = ClientSession::start(io);
        let mut header = [0; 8];
        let first = session.reserve().unwrap().open().await.unwrap();
        peer.read_exact(&mut header).await.unwrap();
        assert_eq!(header, [1, 0, 0, 0, 3, 0, 0, 0]);

        let mut second = session.reserve().unwrap().open().await.unwrap();
        peer.read_exact(&mut header).await.unwrap();
        assert_eq!(header, [1, 0, 0, 0, 5, 0, 0, 0]);
        assert_eq!(session.active_streams(), 2);

        drop(first);
        peer.read_exact(&mut header).await.unwrap();
        assert_eq!(header, [1, 1, 0, 0, 3, 0, 0, 0]);
        assert_eq!(session.active_streams(), 1);
        peer.write_all(&[1, 2, 3, 0, 5, 0, 0, 0, b'a', b'b', b'c'])
            .await
            .unwrap();
        let mut payload = [0; 3];
        second.read_exact(&mut payload).await.unwrap();
        assert_eq!(&payload, b"abc");

        second.shutdown().await.unwrap();
        peer.read_exact(&mut header).await.unwrap();
        assert_eq!(header, [1, 1, 0, 0, 5, 0, 0, 0]);
        assert_eq!(second.read(&mut payload).await.unwrap(), 0);
        assert_eq!(session.active_streams(), 0);

        let mut third = session.reserve().unwrap().open().await.unwrap();
        peer.read_exact(&mut header).await.unwrap();
        assert_eq!(header, [1, 0, 0, 0, 7, 0, 0, 0]);
        peer.write_all(&[1, 2, 3, 0, 7, 0, 0, 0, b'x', b'y', b'z'])
            .await
            .unwrap();
        peer.write_all(&[1, 1, 0, 0, 7, 0, 0, 0]).await.unwrap();
        third.read_exact(&mut payload).await.unwrap();
        assert_eq!(&payload, b"xyz");
        assert_eq!(third.read(&mut payload).await.unwrap(), 0);
        assert_eq!(
            third.write(b"x").await.unwrap_err().kind(),
            io::ErrorKind::BrokenPipe
        );
        drop(third);
        peer.read_exact(&mut header).await.unwrap();
        assert_eq!(header, [1, 1, 0, 0, 7, 0, 0, 0]);
        assert_eq!(session.active_streams(), 0);
    }
}
