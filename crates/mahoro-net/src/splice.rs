//! Zero-copy Linux/Android TCP-to-TCP bidirectional relay backed by `splice(2)`.

use std::collections::VecDeque;
use std::future::poll_fn;
use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use tokio::io::Interest;
use tokio::net::TcpStream;
use tokio::sync::Notify;

/// Keep pooled pipes and short exchanges at two GSO batches.
const SPLICE_CHUNK: usize = 128 * 1024;
/// Concurrent bulk downloads can borrow another two batches. Bound the
/// additional per-user pipe quota across all relays to 2 MiB.
const DOWNLOAD_CHUNK: usize = 2 * SPLICE_CHUNK;
const BULK_SLOTS: usize = 16;
static BULK_PIPES: tokio::sync::Semaphore = tokio::sync::Semaphore::const_new(BULK_SLOTS);
/// Maximum cached idle pipes kept to amortize `pipe2`/`F_SETPIPE_SZ`/`close`.
const MAX_POOLED_PIPES: usize = 16;
/// Back off across the entire pool if the kernel still refuses growth on reuse.
const RESIZE_COOLDOWN: Duration = Duration::from_secs(1);

struct Pipe {
    read: OwnedFd,
    write: OwnedFd,
    resized: bool,
}

struct PipePool {
    // Keep full-sized pipes at the back, even if smaller ones finish last.
    idle: Mutex<VecDeque<Pipe>>,
    retry_after: Mutex<Option<Instant>>,
    target_size: libc::c_int,
}

static PIPE_POOL: PipePool = PipePool::new(SPLICE_CHUNK as libc::c_int);

impl PipePool {
    const fn new(target_size: libc::c_int) -> Self {
        Self {
            idle: Mutex::new(VecDeque::new()),
            retry_after: Mutex::new(None),
            target_size,
        }
    }

    fn acquire(&self) -> io::Result<Pipe> {
        let cached = self.idle.lock().ok().and_then(|mut idle| idle.pop_back());
        let Some(mut pipe) = cached else {
            let mut pipe = Pipe::create()?;
            pipe.resize(self.target_size);
            return Ok(pipe);
        };

        // Per-user page pressure may have cleared. Probe outside the idle
        // lock; other borrowers needn't wait or probe a permanent cap too.
        if !pipe.resized
            && let Ok(mut retry_after) = self.retry_after.try_lock()
            && retry_after.is_none_or(|at| Instant::now() >= at)
        {
            pipe.resize(self.target_size);
            *retry_after = (!pipe.resized).then(|| Instant::now() + RESIZE_COOLDOWN);
        }
        Ok(pipe)
    }

    fn release_empty(&self, pipe: Pipe) {
        let Ok(mut idle) = self.idle.lock() else {
            return;
        };
        let evicted = if idle.len() == MAX_POOLED_PIPES {
            if !pipe.resized || idle[0].resized {
                return;
            }
            idle.pop_front()
        } else {
            None
        };
        if pipe.resized {
            idle.push_back(pipe);
        } else {
            idle.push_front(pipe);
        }
        drop(idle);
        drop(evicted);
    }
}

impl Pipe {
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

        Ok(Self {
            read,
            write,
            resized: false,
        })
    }

    fn resize(&mut self, target_size: libc::c_int) {
        self.resized = self.try_resize(target_size);
    }

    fn try_resize(&self, target_size: libc::c_int) -> bool {
        #[expect(
            unsafe_code,
            reason = "F_SETPIPE_SZ resizes the owned kernel pipe buffer"
        )]
        let size = unsafe { libc::fcntl(self.write.as_raw_fd(), libc::F_SETPIPE_SZ, target_size) };
        size >= target_size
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
    prefix: impl AsRef<[u8]>,
    download: bool,
    mut on_bytes: F,
) -> io::Result<()>
where
    F: FnMut(usize),
{
    let bytes = prefix.as_ref();
    let mut written = 0usize;
    while written < bytes.len() {
        match dst.try_write(&bytes[written..]) {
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

    // An owned sniff/prefetch buffer is no longer needed once its last
    // byte has been accepted. Do not pin it until a long-lived stream ends.
    drop(prefix);

    // Each socket has a single reader and a single writer. Use Tokio's
    // per-direction waker instead of queueing a new waiter on each stall.
    // Idle directions don't borrow a pipe until their first readable event.
    poll_fn(|cx| src.poll_read_ready(cx)).await?;
    let mut pipe = PIPE_POOL.acquire()?;
    let src_fd = src.as_raw_fd();
    let dst_fd = dst.as_raw_fd();
    let mut until_tune: usize = if download { 64 * 1024 } else { 0 };
    let mut bulk = None;
    let mut chunk = SPLICE_CHUNK;
    let mut started = false;
    let result = loop {
        let mut buffered = match src.try_io(Interest::READABLE, || {
            splice_fd(src_fd, pipe.write.as_raw_fd(), chunk)
        }) {
            Ok(0) => {
                shutdown_write(dst);
                break Ok(());
            }
            Ok(n) => n,
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                // Prefetch or the VLESS prelude may have consumed the entire
                // readable event. Don't pin an idle reverse pipe for the body.
                if !started {
                    PIPE_POOL.release_empty(pipe);
                    poll_fn(|cx| src.poll_read_ready(cx)).await?;
                    pipe = PIPE_POOL.acquire()?;
                } else {
                    poll_fn(|cx| src.poll_read_ready(cx)).await?;
                }
                continue;
            }
            Err(e) => break Err(e),
        };
        started = true;

        // Count across short reads: a relay peer may only send 16 KiB at a
        // time, even on a sustained download. Skip the syscalls for short replies.
        if until_tune != 0 {
            until_tune = until_tune.saturating_sub(buffered);
            if until_tune == 0 {
                // A lone download benefits from shorter bursts. Only pay the
                // extra buffering cost when competing for CPU with other relays.
                bulk = BULK_PIPES.try_acquire().ok();
                if bulk.is_some()
                    && pipe.resized
                    && BULK_PIPES.available_permits() < BULK_SLOTS - 1
                    && pipe.try_resize(DOWNLOAD_CHUNK as libc::c_int)
                {
                    chunk = DOWNLOAD_CHUNK;
                }
                // Allow two windows of unsent data, not counting bytes in flight.
                let client = socket2::SockRef::from(dst);
                if matches!(client.tcp_notsent_lowat(), Ok(0)) {
                    let _ = client.set_tcp_notsent_lowat((2 * chunk) as u32);
                }
            }
        }
        // Publish once per window, but report partial writes before returning
        // an error or awaiting readiness so cancellation cannot lose progress.
        let mut unreported = buffered;
        while buffered > 0 {
            let result = dst.try_io(Interest::WRITABLE, || {
                splice_fd(pipe.read.as_raw_fd(), dst_fd, buffered)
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
    };
    // Only the read-side exits reach here, with an empty pipe. Never cache
    // oversize pipes, nor a partial write after failure or cancellation.
    if chunk == SPLICE_CHUNK || pipe.try_resize(SPLICE_CHUNK as libc::c_int) {
        PIPE_POOL.release_empty(pipe);
    }
    drop(bulk);
    result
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
    prefix: impl AsRef<[u8]>,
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
    // Construct both directions inside the join, not in the captures of
    // another async block that lives as long as the relay.
    tokio::select! {
        _ = cancel.notified() => Ok(()),
        res = async {
            tokio::try_join!(splice_one_way(a, b, prefix, false, on_upload), async {
                download_prelude.await?;
                splice_one_way(b, a, [], true, on_download).await
            })
        } => res.map(|_| ()),
    }
}

#[cfg(test)]
mod tests {
    use std::os::fd::AsRawFd;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::{Duration, Instant};

    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::{TcpListener, TcpStream};
    use tokio::sync::Notify;

    use super::{MAX_POOLED_PIPES, Pipe, PipePool, splice_bidirectional};

    #[test]
    fn full_size_pipes_survive_late_returns_and_a_full_degraded_pool() {
        // A one-page target works even when the host forbids pipe growth.
        let pool = PipePool::new(1);
        let preferred = pool.acquire().unwrap();
        assert!(preferred.resized);
        let fd = preferred.read.as_raw_fd();
        let small = Pipe::create().unwrap();
        pool.release_empty(preferred);
        pool.release_empty(small);
        let preferred = pool.acquire().unwrap();
        assert_eq!(preferred.read.as_raw_fd(), fd);

        for _ in 1..MAX_POOLED_PIPES {
            pool.release_empty(Pipe::create().unwrap());
        }
        pool.release_empty(preferred);
        let preferred = pool.acquire().unwrap();
        assert_eq!(preferred.read.as_raw_fd(), fd);
    }

    #[test]
    fn failed_resize_backs_off_across_pipes_then_recovers_on_reuse() {
        // Linux rejects sizes above 1 GiB before allocating any pages.
        let mut pool = PipePool::new(libc::c_int::MAX);
        let first = pool.acquire().unwrap();
        let second = pool.acquire().unwrap();
        pool.release_empty(first);
        pool.release_empty(second);
        let first = pool.acquire().unwrap();
        assert!(!first.resized);
        // Move the deadline instead of relying on elapsed test time.
        let deadline = pool.retry_after.get_mut().unwrap().as_mut().unwrap();
        *deadline += Duration::from_secs(3600);
        pool.target_size = 1;
        let second = pool.acquire().unwrap();
        assert!(!second.resized);
        pool.release_empty(second);
        *pool.retry_after.get_mut().unwrap() = Some(Instant::now());
        assert!(pool.acquire().unwrap().resized);
        pool.release_empty(first);
        assert!(pool.acquire().unwrap().resized);
    }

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

        let prefix = Arc::<[u8]>::from(&b"pi"[..]);
        let retained = Arc::downgrade(&prefix);
        let relay = tokio::spawn(async move {
            super::splice_bidirectional_with_download_prelude(
                &relay_in,
                &relay_out,
                prefix,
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
            assert!(retained.upgrade().is_none());
            server.write_all(&frame).await.unwrap();
            server.shutdown().await.unwrap();
        });

        client.write_all(b"ng").await.unwrap();
        client.shutdown().await.unwrap();
        let mut got = Vec::new();
        client.read_to_end(&mut got).await.unwrap();
        assert_eq!(got, expected);

        srv.await.unwrap();
        relay.await.unwrap();
        assert_eq!(down_bytes.load(Ordering::Relaxed), expected.len());
    }
}
