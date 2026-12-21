//! Zero-copy Linux/Android TCP-to-TCP bidirectional relay backed by `splice(2)`.

use std::future::poll_fn;
use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::sync::Mutex;

use tokio::io::Interest;
use tokio::net::TcpStream;
use tokio::sync::Notify;

/// Leave room for several GSO batches even with partially filled pipe pages.
/// Linux allocates payload pages only as data arrives.
const SPLICE_CHUNK: usize = 256 * 1024;
/// Drain one GSO-sized burst at a time without shrinking the read window.
const WRITE_BURST: usize = 64 * 1024;
/// Maximum cached idle pipes kept to amortize `pipe2`/`F_SETPIPE_SZ`/`close`.
const MAX_POOLED_PIPES: usize = 16;

struct Pipe {
    read: OwnedFd,
    write: OwnedFd,
}

static PIPE_POOL: Mutex<Vec<Pipe>> = Mutex::new(Vec::new());

impl Pipe {
    fn acquire() -> io::Result<Self> {
        if let Ok(mut pool) = PIPE_POOL.lock()
            && let Some(pipe) = pool.pop()
        {
            return Ok(pipe);
        }
        Self::create()
    }

    fn create() -> io::Result<Self> {
        let mut fds = [-1i32; 2];
        #[expect(
            unsafe_code,
            reason = "pipe2 creates a non-blocking CLOEXEC kernel pipe for zero-copy splice"
        )]
        let rc = unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_CLOEXEC | libc::O_NONBLOCK) };
        if rc != 0 {
            return Err(io::Error::last_os_error());
        }
        #[expect(
            unsafe_code,
            reason = "pipe2 returned two freshly created owned file descriptors"
        )]
        let (read, write) = unsafe { (OwnedFd::from_raw_fd(fds[0]), OwnedFd::from_raw_fd(fds[1])) };

        // Best-effort pipe buffer resize so each splice moves up to SPLICE_CHUNK bytes.
        #[expect(
            unsafe_code,
            reason = "F_SETPIPE_SZ resizes the owned kernel pipe buffer"
        )]
        let _ = unsafe {
            libc::fcntl(
                write.as_raw_fd(),
                libc::F_SETPIPE_SZ,
                SPLICE_CHUNK as libc::c_int,
            )
        };

        Ok(Self { read, write })
    }

    /// Returns an empty pipe back to the pool so subsequent connections skip syscalls.
    fn release_empty(self) {
        if let Ok(mut pool) = PIPE_POOL.lock()
            && pool.len() < MAX_POOLED_PIPES
        {
            pool.push(self);
        }
    }
}

fn splice_fd(fd_in: RawFd, fd_out: RawFd, len: usize) -> io::Result<usize> {
    let flags = libc::SPLICE_F_MOVE | libc::SPLICE_F_NONBLOCK;
    loop {
        #[expect(
            unsafe_code,
            reason = "splice moves kernel page references between two valid file descriptors"
        )]
        let n = unsafe {
            libc::splice(
                fd_in,
                std::ptr::null_mut(),
                fd_out,
                std::ptr::null_mut(),
                len,
                flags,
            )
        };
        if n >= 0 {
            return Ok(n as usize);
        }
        let err = io::Error::last_os_error();
        if err.kind() == io::ErrorKind::Interrupted {
            continue;
        }
        return Err(err);
    }
}

fn shutdown_write(stream: &TcpStream) {
    #[expect(
        unsafe_code,
        reason = "shutdown(SHUT_WR) sends TCP FIN on a valid borrowed TcpStream descriptor"
    )]
    let _ = unsafe { libc::shutdown(stream.as_raw_fd(), libc::SHUT_WR) };
}

async fn splice_one_way<F>(
    src: &TcpStream,
    dst: &TcpStream,
    prefix: &[u8],
    download: bool,
    mut on_bytes: F,
) -> io::Result<()>
where
    F: FnMut(usize),
{
    let mut written = 0usize;
    while written < prefix.len() {
        match dst.try_write(&prefix[written..]) {
            Ok(0) => {
                return Err(io::Error::new(
                    io::ErrorKind::WriteZero,
                    "write zero byte into destination",
                ));
            }
            Ok(n) => {
                written += n;
                on_bytes(n);
            }
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                poll_fn(|cx| dst.poll_write_ready(cx)).await?;
            }
            Err(e) => return Err(e),
        }
    }

    // Each socket has a single reader and a single writer. Use Tokio's
    // per-direction waker instead of queueing a new waiter on each stall.
    // Idle directions don't borrow a pipe until their first readable event.
    poll_fn(|cx| src.poll_read_ready(cx)).await?;
    let pipe = Pipe::acquire()?;
    let pipe_rd = pipe.read.as_raw_fd();
    let pipe_wr = pipe.write.as_raw_fd();
    let src_fd = src.as_raw_fd();
    let dst_fd = dst.as_raw_fd();
    let burst = if download { WRITE_BURST } else { SPLICE_CHUNK };
    let mut tune_queue = download;
    loop {
        let mut buffered = match src.try_io(Interest::READABLE, || {
            splice_fd(src_fd, pipe_wr, SPLICE_CHUNK)
        }) {
            Ok(0) => {
                shutdown_write(dst);
                pipe.release_empty();
                return Ok(());
            }
            Ok(n) => n,
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                poll_fn(|cx| src.poll_read_ready(cx)).await?;
                continue;
            }
            Err(e) => {
                pipe.release_empty();
                return Err(e);
            }
        };

        // Only tune sustained downloads. Small replies and interactive flows
        // should neither pay the socket-option calls nor change queue policy.
        if tune_queue && buffered > WRITE_BURST {
            tune_queue = false;
            let client = socket2::SockRef::from(dst);
            if matches!(client.tcp_notsent_lowat(), Ok(0)) {
                let _ = client.set_tcp_notsent_lowat((2 * SPLICE_CHUNK) as u32);
            }
        }
        // Publish the drained window once, not once per GSO burst. Account
        // partial progress before any error or await (including cancellation).
        let mut unreported = buffered;
        while buffered > 0 {
            let result = dst.try_io(Interest::WRITABLE, || {
                splice_fd(pipe_rd, dst_fd, buffered.min(burst))
            });
            if let Ok(n @ 1..) = result {
                buffered -= n;
                continue;
            }
            if unreported != buffered {
                on_bytes(unreported - buffered);
                unreported = buffered;
            }
            match result {
                Ok(_) => {
                    // Drop pipe with unread bytes rather than returning it to the pool.
                    return Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "splice wrote zero bytes",
                    ));
                }
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                    poll_fn(|cx| dst.poll_write_ready(cx)).await?;
                }
                Err(e) => return Err(e),
            }
        }
        on_bytes(unreported);
    }
}

/// Relays bytes in both directions between two [`TcpStream`]s via kernel `splice(2)`.
pub async fn splice_bidirectional<FU, FD>(
    a: &TcpStream,
    b: &TcpStream,
    prefix: &[u8],
    on_upload: FU,
    on_download: FD,
    cancel: &Notify,
) -> io::Result<()>
where
    FU: FnMut(usize),
    FD: FnMut(usize),
{
    splice_bidirectional_with_download_prelude(
        a,
        b,
        prefix,
        async { Ok(()) },
        on_upload,
        on_download,
        cancel,
    )
    .await
}

/// Relays bytes in both directions via kernel `splice(2)`, running `download_prelude` on the
/// `b -> a` direction before entering zero-copy splicing (e.g. stripping a VLESS response header).
pub async fn splice_bidirectional_with_download_prelude<FU, FD, P>(
    a: &TcpStream,
    b: &TcpStream,
    prefix: &[u8],
    download_prelude: P,
    on_upload: FU,
    on_download: FD,
    cancel: &Notify,
) -> io::Result<()>
where
    FU: FnMut(usize),
    FD: FnMut(usize),
    P: std::future::Future<Output = io::Result<()>>,
{
    let up = splice_one_way(a, b, prefix, false, on_upload);
    let down = async {
        download_prelude.await?;
        splice_one_way(b, a, &[], true, on_download).await
    };
    tokio::select! {
        _ = cancel.notified() => Ok(()),
        res = async { tokio::try_join!(up, down) } => res.map(|_| ()),
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::{TcpListener, TcpStream};
    use tokio::sync::Notify;

    use super::splice_bidirectional;

    #[tokio::test]
    async fn bidirectional_splice_transfers_large_payload_and_half_closes() {
        let l1 = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let l2 = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let a1 = l1.local_addr().unwrap();
        let a2 = l2.local_addr().unwrap();

        let (c1, s1) = tokio::join!(TcpStream::connect(a1), l1.accept());
        let (c2, s2) = tokio::join!(TcpStream::connect(a2), l2.accept());
        let (mut client, (relay_in, _)) = (c1.unwrap(), s1.unwrap());
        let (relay_out, (mut server, _)) = (c2.unwrap(), s2.unwrap());

        let up_bytes = Arc::new(AtomicUsize::new(0));
        let down_bytes = Arc::new(AtomicUsize::new(0));
        let up_c = Arc::clone(&up_bytes);
        let down_c = Arc::clone(&down_bytes);
        let cancel = Notify::new();

        let relay = tokio::spawn(async move {
            splice_bidirectional(
                &relay_in,
                &relay_out,
                &[],
                move |n| {
                    up_c.fetch_add(n, Ordering::Relaxed);
                },
                move |n| {
                    down_c.fetch_add(n, Ordering::Relaxed);
                },
                &cancel,
            )
            .await
            .unwrap();
        });

        let payload = vec![0x5Au8; 2 * 1024 * 1024 + 137];
        let expected = payload.clone();

        let srv = tokio::spawn(async move {
            let mut got = Vec::new();
            server.read_to_end(&mut got).await.unwrap();
            assert_eq!(got.len(), expected.len());
            assert_eq!(got, expected);
            server.write_all(&got).await.unwrap();
            server.shutdown().await.unwrap();
        });

        client.write_all(&payload).await.unwrap();
        client.shutdown().await.unwrap();
        let mut reply = Vec::new();
        client.read_to_end(&mut reply).await.unwrap();
        assert_eq!(reply, payload);

        srv.await.unwrap();
        relay.await.unwrap();
        assert_eq!(up_bytes.load(Ordering::Relaxed), payload.len());
        assert_eq!(down_bytes.load(Ordering::Relaxed), payload.len());
    }

    #[tokio::test]
    async fn splice_with_download_prelude_strips_coalesced_header_before_splicing() {
        let l1 = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let l2 = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let (c1, s1) = tokio::join!(TcpStream::connect(l1.local_addr().unwrap()), l1.accept());
        let (c2, s2) = tokio::join!(TcpStream::connect(l2.local_addr().unwrap()), l2.accept());
        let (mut client, (relay_in, _)) = (c1.unwrap(), s1.unwrap());
        let (relay_out, (mut server, _)) = (c2.unwrap(), s2.unwrap());

        let down_bytes = Arc::new(AtomicUsize::new(0));
        let down_c = Arc::clone(&down_bytes);
        let cancel = Notify::new();

        let relay = tokio::spawn(async move {
            super::splice_bidirectional_with_download_prelude(
                &relay_in,
                &relay_out,
                &[],
                async {
                    let mut hdr = [0u8; 5];
                    let mut got = 0;
                    while got < hdr.len() {
                        match relay_out.try_read(&mut hdr[got..]) {
                            Ok(n) => got += n,
                            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                                relay_out.readable().await?;
                            }
                            Err(e) => return Err(e),
                        }
                    }
                    assert_eq!(&hdr, &[0, 3, b'a', b'b', b'c']);
                    Ok(())
                },
                |_| {},
                move |n| {
                    down_c.fetch_add(n, Ordering::Relaxed);
                },
                &cancel,
            )
            .await
            .unwrap();
        });

        let expected = vec![0x3Cu8; 512 * 1024 + 19];
        let mut frame = Vec::with_capacity(5 + expected.len());
        frame.extend_from_slice(&[0, 3, b'a', b'b', b'c']);
        frame.extend_from_slice(&expected);

        let srv = tokio::spawn(async move {
            let mut req = [0u8; 4];
            server.read_exact(&mut req).await.unwrap();
            assert_eq!(&req, b"ping");
            server.write_all(&frame).await.unwrap();
            server.shutdown().await.unwrap();
        });

        client.write_all(b"ping").await.unwrap();
        client.shutdown().await.unwrap();
        let mut got = Vec::new();
        client.read_to_end(&mut got).await.unwrap();
        assert_eq!(got, expected);

        srv.await.unwrap();
        relay.await.unwrap();
        assert_eq!(down_bytes.load(Ordering::Relaxed), expected.len());
    }
}
