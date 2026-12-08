//! Run sing-mux's YAMux probes around the crate's stream implementation.

use std::future::Future;
use std::io;
use std::pin::Pin;
use std::task::{Context, Poll, ready};
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::time::{Instant, Sleep, sleep_until};

const INTERVAL: Duration = Duration::from_secs(30);
const PROBE_TIMEOUT: Duration = Duration::from_secs(10);
const HEADER_SIZE: usize = 12;
const DATA: u8 = 0;
const PING: u8 = 2;
const SYN: u16 = 1;
const ACK: u16 = 2;

type Header = [u8; HEADER_SIZE];

fn ping(flags: u16, id: u32) -> Header {
    let mut header = [0; HEADER_SIZE];
    header[1] = PING;
    header[2..4].copy_from_slice(&flags.to_be_bytes());
    header[8..12].copy_from_slice(&id.to_be_bytes());
    header
}

fn value(header: &Header) -> u32 {
    u32::from_be_bytes(header[8..12].try_into().unwrap())
}

fn body_len(header: &Header) -> usize {
    if header[1] == DATA {
        value(header) as usize
    } else {
        0
    }
}

struct Probe {
    header: Header,
    written: usize,
    deadline: Instant,
    keepalive: bool,
}

impl Probe {
    fn new(id: u32, now: Instant, keepalive: bool) -> Self {
        Self {
            header: ping(SYN, id),
            written: 0,
            deadline: now + PROBE_TIMEOUT,
            keepalive,
        }
    }
}

struct Probes {
    current: Option<Probe>,
    next_id: u32,
    next_rtt: Option<Instant>,
    idle_deadline: Instant,
    timer: Pin<Box<Sleep>>,
    library_ping: Option<u32>,
}

impl Probes {
    fn new(now: Instant) -> Self {
        Self {
            current: Some(Probe::new(0, now, false)),
            next_id: 1,
            next_rtt: None,
            idle_deadline: now + INTERVAL,
            timer: Box::pin(sleep_until(now + PROBE_TIMEOUT)),
            library_ping: None,
        }
    }

    fn finish(&mut self, now: Instant) {
        self.current = None;
        // The reference starts its RTT interval after the first measurement completes.
        self.next_rtt.get_or_insert(now + INTERVAL);
    }

    fn poll_timer(&mut self, cx: &mut Context<'_>) -> io::Result<()> {
        let now = Instant::now();
        if let Some(probe) = &self.current
            && now >= probe.deadline
        {
            if probe.keepalive || (1..HEADER_SIZE).contains(&probe.written) {
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "YAMux keepalive or probe write timed out",
                ));
            }
            self.finish(now);
        }

        let idle = now >= self.idle_deadline;
        let rtt = self.next_rtt.is_some_and(|deadline| now >= deadline);
        if rtt {
            self.next_rtt = Some(now + INTERVAL);
        }
        if idle || rtt {
            if let Some(probe) = &mut self.current {
                probe.keepalive |= idle;
            } else {
                self.current = Some(Probe::new(self.next_id, now, idle));
                self.next_id = self.next_id.wrapping_add(1);
            }
        }

        let mut deadline = self.idle_deadline;
        if let Some(probe) = &self.current {
            deadline = if probe.keepalive {
                probe.deadline
            } else {
                deadline.min(probe.deadline)
            };
        }
        if let Some(next_rtt) = self.next_rtt {
            deadline = deadline.min(next_rtt);
        }
        if self.timer.deadline() != deadline {
            self.timer.as_mut().reset(deadline);
        }
        if self.timer.as_mut().poll(cx).is_ready() {
            cx.waker().wake_by_ref();
        }
        Ok(())
    }

    fn receive(&mut self, header: &mut Header) -> bool {
        let now = Instant::now();
        if !self.current.as_ref().is_some_and(|probe| probe.keepalive) {
            self.idle_deadline = now + INTERVAL;
        }
        if header[0] != 0 || header[1] != PING || header[3] & SYN as u8 != 0 {
            return true;
        }

        if let Some(probe) = &self.current
            && probe.written == HEADER_SIZE
            && value(header) == value(&probe.header)
        {
            self.idle_deadline = now + INTERVAL;
            self.finish(now);
            // The crate uses RTT to tune its receive window. Feed it a peer response
            // when it has a pending measurement, using the ID it expects.
            if let Some(id) = self.library_ping.take() {
                *header = ping(ACK, id);
                return true;
            }
        }
        false
    }

    fn poll_write(
        &mut self,
        io: &mut (impl AsyncWrite + Unpin),
        cx: &mut Context<'_>,
    ) -> Poll<io::Result<()>> {
        if let Some(probe) = &mut self.current
            && probe.written < HEADER_SIZE
        {
            while probe.written < HEADER_SIZE {
                let written =
                    ready!(Pin::new(&mut *io).poll_write(cx, &probe.header[probe.written..]))?;
                if written == 0 {
                    return Poll::Ready(Err(io::ErrorKind::WriteZero.into()));
                }
                probe.written += written;
            }
            probe.deadline = Instant::now() + PROBE_TIMEOUT;
        }
        Poll::Ready(Ok(()))
    }
}

pub(super) struct KeepaliveIo<IO> {
    io: IO,
    probes: Probes,
    read_header: Header,
    header_read: usize,
    header_delivered: usize,
    read_body: usize,
    write_remaining: usize,
}

impl<IO> KeepaliveIo<IO> {
    pub(super) fn new(io: IO) -> Self {
        Self {
            io,
            probes: Probes::new(Instant::now()),
            read_header: [0; HEADER_SIZE],
            header_read: 0,
            header_delivered: 0,
            read_body: 0,
            write_remaining: 0,
        }
    }
}

impl<IO: AsyncRead + Unpin> AsyncRead for KeepaliveIo<IO> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        output: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if output.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        if this.read_body != 0 {
            let limit = this.read_body.min(output.remaining());
            let mut body = ReadBuf::new(output.initialize_unfilled_to(limit));
            ready!(Pin::new(&mut this.io).poll_read(cx, &mut body))?;
            let count = body.filled().len();
            this.read_body -= count;
            output.advance(count);
            return Poll::Ready(Ok(()));
        }

        loop {
            while this.header_read < HEADER_SIZE {
                let mut header = ReadBuf::new(&mut this.read_header[this.header_read..]);
                ready!(Pin::new(&mut this.io).poll_read(cx, &mut header))?;
                if header.filled().is_empty() {
                    return Poll::Ready(if this.header_read == 0 {
                        Ok(())
                    } else {
                        Err(io::ErrorKind::UnexpectedEof.into())
                    });
                }
                this.header_read += header.filled().len();
            }
            if this.header_delivered == 0 && !this.probes.receive(&mut this.read_header) {
                this.header_read = 0;
                continue;
            }

            let count = (HEADER_SIZE - this.header_delivered).min(output.remaining());
            let end = this.header_delivered + count;
            output.put_slice(&this.read_header[this.header_delivered..end]);
            this.header_delivered = end;
            if end == HEADER_SIZE {
                this.read_body = body_len(&this.read_header);
                this.header_read = 0;
                this.header_delivered = 0;
            }
            return Poll::Ready(Ok(()));
        }
    }
}

impl<IO: AsyncWrite + Unpin> AsyncWrite for KeepaliveIo<IO> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        input: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        this.probes.poll_timer(cx)?;
        if this.write_remaining != 0 {
            let count = ready!(Pin::new(&mut this.io).poll_write(cx, input))?;
            this.write_remaining -= count;
            return Poll::Ready(Ok(count));
        }

        // yamux writes a frame's header separately from its body. Inject probes only
        // before a new header, and replace the crate's probes with our own schedule.
        let header: &Header = input.try_into().map_err(|_| {
            io::Error::new(io::ErrorKind::InvalidData, "expected a YAMux frame header")
        })?;
        if header[0..4] == [0, PING, 0, SYN as u8] {
            this.probes.library_ping = Some(value(header));
            return Poll::Ready(Ok(HEADER_SIZE));
        }
        ready!(this.probes.poll_write(&mut this.io, cx))?;
        let count = ready!(Pin::new(&mut this.io).poll_write(cx, input))?;
        this.write_remaining = HEADER_SIZE - count + body_len(header);
        Poll::Ready(Ok(count))
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        this.probes.poll_timer(cx)?;
        if this.write_remaining == 0 {
            ready!(this.probes.poll_write(&mut this.io, cx))?;
        }
        Pin::new(&mut this.io).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().io).poll_shutdown(cx)
    }
}
