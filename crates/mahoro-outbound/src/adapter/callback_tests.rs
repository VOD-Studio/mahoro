use std::io::{self, IoSlice};
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, Waker};

use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

use super::{on_first_write, with_pending_handshake};

type Trace = Arc<Mutex<Vec<String>>>;

struct RecordingStream {
    trace: Trace,
    pending: bool,
    fail_first: bool,
}

impl RecordingStream {
    fn record_write(&mut self, len: usize) -> Poll<io::Result<usize>> {
        if std::mem::take(&mut self.pending) {
            return Poll::Pending;
        }
        self.trace.lock().unwrap().push(format!("write:{len}"));
        if std::mem::take(&mut self.fail_first) {
            Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()))
        } else {
            Poll::Ready(Ok(len))
        }
    }
}

impl AsyncRead for RecordingStream {
    fn poll_read(
        self: Pin<&mut Self>,
        _: &mut Context<'_>,
        _: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

impl AsyncWrite for RecordingStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        _: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        self.record_write(buf.len())
    }

    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        _: &mut Context<'_>,
        bufs: &[IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        self.record_write(bufs.iter().map(|buf| buf.len()).sum())
    }

    fn is_write_vectored(&self) -> bool {
        true
    }

    fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

fn record_callback(trace: Trace, name: &'static str) -> impl FnOnce(Option<&io::Error>) {
    move |error| {
        let failed = error.is_some_and(|error| error.kind() == io::ErrorKind::BrokenPipe);
        trace.lock().unwrap().push(format!("{name}:{failed}"));
    }
}

fn write_scenario(vectored: bool) -> String {
    let trace: Trace = Arc::default();
    let stream = with_pending_handshake(
        Box::new(RecordingStream {
            trace: trace.clone(),
            pending: true,
            fail_first: vectored,
        }),
        None,
    );
    let inner = on_first_write(stream, record_callback(trace.clone(), "inner"));
    let mut outer = on_first_write(inner, record_callback(trace.clone(), "outer"));
    let mut cx = Context::from_waker(Waker::noop());
    trace
        .lock()
        .unwrap()
        .push(format!("handshake:{}", outer.as_ref().needs_handshake()));

    let bufs = [IoSlice::new(b"fi"), IoSlice::new(b"rst")];
    let mut first_write = || {
        if vectored {
            assert!(outer.is_write_vectored());
            Pin::new(&mut outer).poll_write_vectored(&mut cx, &bufs)
        } else {
            Pin::new(&mut outer).poll_write(&mut cx, b"first")
        }
    };
    assert!(first_write().is_pending());
    assert_eq!(trace.lock().unwrap().len(), 1);
    let result = first_write();
    if vectored {
        assert!(matches!(result, Poll::Ready(Err(_))));
    } else {
        assert!(matches!(result, Poll::Ready(Ok(5))));
    }
    trace
        .lock()
        .unwrap()
        .push(format!("handshake:{}", outer.as_ref().needs_handshake()));
    assert!(matches!(
        Pin::new(&mut outer).poll_write(&mut cx, b"second"),
        Poll::Ready(Ok(6))
    ));
    format!("[{}]", trace.lock().unwrap().join(" "))
}

#[test]
fn first_write_callbacks_run_once_after_scalar_and_vectored_writes() {
    let expected = std::env::var("MAHORO_CALLBACK_WRITE_TRACE").unwrap_or_else(|_| {
        concat!(
            "[handshake:true write:5 inner:false outer:false handshake:false write:6]\n",
            "[handshake:true write:5 inner:true outer:true handshake:false write:6]",
        )
        .to_owned()
    });
    assert_eq!(
        format!("{}\n{}", write_scenario(false), write_scenario(true)),
        expected
    );
}
