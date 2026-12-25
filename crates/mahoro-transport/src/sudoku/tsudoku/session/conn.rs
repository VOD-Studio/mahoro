//! Async stream carrier for an established Sudoku v2 (`tsudoku`) session.

use std::io;
use std::pin::Pin;
use std::task::{Context, Poll, ready};

use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

use super::super::codec::ascii::OwnedAsciiDecoder;
use super::super::codec::{Dir, Keys, PackedDecoder, PackedEncoder};
use super::{ClientHelloFinish, TAG_SIZE, Transcript};

const WRITE_CHUNK: usize = 32 << 10;
const READ_BUF_SIZE: usize = 16 << 10;
const HELLO_BUF_SIZE: usize = 4096;

/// An established Sudoku v2 session carrying packed symbols over `IO`.
pub struct SessionConn<IO> {
    inner: IO,
    enc: PackedEncoder,
    out: Vec<u8>,
    out_off: usize,
    hello_pending: bool,
    read_state: ReadState,
    in_buf: Vec<u8>,
    in_off: usize,
    part: [u8; 5],
    have: usize,
    scratch: Vec<u8>,
    extra: Vec<u8>,
    extra_off: usize,
}

enum ReadState {
    PendingHello(Box<PendingServerHello>),
    Active(Box<PackedDecoder>),
    Failed,
}

struct PendingServerHello {
    finish: ClientHelloFinish,
    decoder: OwnedAsciiDecoder,
    phase: HelloPhase,
    raw: Vec<u8>,
    raw_pos: usize,
}

enum HelloPhase {
    Header {
        buf: [u8; 34],
        got: usize,
    },
    Body {
        transcript: Transcript,
        k: [u8; 32],
        body_len: usize,
        buf: Vec<u8>,
        got: usize,
    },
}

impl<IO> SessionConn<IO> {
    pub(crate) fn client(
        inner: IO,
        enc: PackedEncoder,
        client_hello: Vec<u8>,
        finish: ClientHelloFinish,
    ) -> Self {
        let decoder = finish.down().owned_decoder(finish.layout());
        Self {
            inner,
            enc,
            out: client_hello,
            out_off: 0,
            hello_pending: true,
            read_state: ReadState::PendingHello(Box::new(PendingServerHello {
                finish,
                decoder,
                phase: HelloPhase::Header {
                    buf: [0; 34],
                    got: 0,
                },
                raw: Vec::new(),
                raw_pos: 0,
            })),
            in_buf: Vec::new(),
            in_off: 0,
            part: [0; 5],
            have: 0,
            scratch: vec![0u8; READ_BUF_SIZE],
            extra: Vec::new(),
            extra_off: 0,
        }
    }

    pub(crate) fn server(
        inner: IO,
        enc: PackedEncoder,
        dec: PackedDecoder,
        server_hello: Vec<u8>,
        rest: Vec<u8>,
    ) -> Self {
        Self {
            inner,
            enc,
            out: server_hello,
            out_off: 0,
            hello_pending: true,
            read_state: ReadState::Active(Box::new(dec)),
            in_buf: rest,
            in_off: 0,
            part: [0; 5],
            have: 0,
            scratch: vec![0u8; READ_BUF_SIZE],
            extra: Vec::new(),
            extra_off: 0,
        }
    }

    pub fn get_ref(&self) -> &IO {
        &self.inner
    }

    fn poll_drain_out(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>>
    where
        IO: AsyncWrite + Unpin,
    {
        while self.out_off < self.out.len() {
            let n = ready!(Pin::new(&mut self.inner).poll_write(cx, &self.out[self.out_off..]))?;
            if n == 0 {
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::WriteZero,
                    "write zero on Sudoku v2 carrier",
                )));
            }
            self.out_off += n;
        }
        self.out.clear();
        self.out_off = 0;
        Poll::Ready(Ok(()))
    }

    fn poll_server_hello(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>>
    where
        IO: AsyncRead + Unpin,
    {
        loop {
            let ReadState::PendingHello(state) = &mut self.read_state else {
                return Poll::Ready(Ok(()));
            };

            if state.raw_pos >= state.raw.len() {
                state.raw.resize(HELLO_BUF_SIZE, 0);
                let mut rb = ReadBuf::new(&mut state.raw);
                match Pin::new(&mut self.inner).poll_read(cx, &mut rb) {
                    Poll::Pending => {
                        state.raw.clear();
                        state.raw_pos = 0;
                        return Poll::Pending;
                    }
                    Poll::Ready(Err(err)) => {
                        self.read_state = ReadState::Failed;
                        return Poll::Ready(Err(err));
                    }
                    Poll::Ready(Ok(())) => {
                        let n = rb.filled().len();
                        if n == 0 {
                            self.read_state = ReadState::Failed;
                            return Poll::Ready(Err(io::Error::new(
                                io::ErrorKind::UnexpectedEof,
                                "unexpected EOF during Sudoku v2 server hello",
                            )));
                        }
                        state.raw.truncate(n);
                        state.raw_pos = 0;
                    }
                }
            }

            let step: io::Result<Option<PackedDecoder>> = match &mut state.phase {
                HelloPhase::Header { buf, got } => {
                    let (n, used) = state
                        .decoder
                        .decode(&mut buf[*got..], &state.raw[state.raw_pos..])?;
                    *got += n;
                    state.raw_pos += used;
                    if *got == 34 {
                        let mut header = *buf;
                        let (transcript, k, body_len) = state.finish.process_header(&mut header)?;
                        state.phase = HelloPhase::Body {
                            transcript,
                            k,
                            body_len,
                            buf: vec![0u8; body_len + TAG_SIZE],
                            got: 0,
                        };
                    }
                    Ok(None)
                }
                HelloPhase::Body {
                    transcript,
                    k,
                    body_len,
                    buf,
                    got,
                } => {
                    let (n, used) = state
                        .decoder
                        .decode(&mut buf[*got..], &state.raw[state.raw_pos..])?;
                    *got += n;
                    state.raw_pos += used;
                    if *got == buf.len() {
                        let s2c = ClientHelloFinish::finish_body(transcript, k, buf, *body_len)?;
                        let keys = Keys {
                            up: state.finish.c2s(),
                            down: s2c,
                        };
                        Ok(Some(PackedDecoder::new(
                            keys,
                            Dir::Down,
                            state.finish.layout(),
                        )))
                    } else {
                        Ok(None)
                    }
                }
            };

            match step {
                Err(err) => {
                    self.read_state = ReadState::Failed;
                    return Poll::Ready(Err(err));
                }
                Ok(Some(dec)) => {
                    if state.raw_pos < state.raw.len() {
                        self.in_buf = state.raw[state.raw_pos..].to_vec();
                        self.in_off = 0;
                    }
                    self.read_state = ReadState::Active(Box::new(dec));
                    return Poll::Ready(Ok(()));
                }
                Ok(None) => {}
            }
        }
    }
}

impl<IO: AsyncRead + Unpin> AsyncRead for SessionConn<IO> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        output: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if output.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        match &this.read_state {
            ReadState::PendingHello(_) => ready!(this.poll_server_hello(cx))?,
            ReadState::Failed => {
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "session: handshake failed",
                )));
            }
            ReadState::Active(_) => {}
        }

        if this.extra_off < this.extra.len() {
            let n = output.remaining().min(this.extra.len() - this.extra_off);
            output.put_slice(&this.extra[this.extra_off..this.extra_off + n]);
            this.extra_off += n;
            if this.extra_off == this.extra.len() {
                this.extra.clear();
                this.extra_off = 0;
            }
            return Poll::Ready(Ok(()));
        }

        loop {
            let have = this.have;
            this.scratch[..have].copy_from_slice(&this.part[..have]);
            let read_len = if this.in_off < this.in_buf.len() {
                let avail = this.in_buf.len() - this.in_off;
                let take = avail.min(this.scratch.len() - have);
                this.scratch[have..have + take]
                    .copy_from_slice(&this.in_buf[this.in_off..this.in_off + take]);
                this.in_off += take;
                if this.in_off == this.in_buf.len() {
                    this.in_buf.clear();
                    this.in_off = 0;
                }
                take
            } else {
                let mut rb = ReadBuf::new(&mut this.scratch[have..]);
                ready!(Pin::new(&mut this.inner).poll_read(cx, &mut rb))?;
                rb.filled().len()
            };

            let total = have + read_len;
            let whole = (total / 5) * 5;
            let rem = total - whole;
            this.part[..rem].copy_from_slice(&this.scratch[whole..total]);
            this.have = rem;

            let ReadState::Active(dec) = &mut this.read_state else {
                unreachable!("active state");
            };
            let decoded = if whole > 0 {
                dec.decode_in_place(&mut this.scratch[..whole])?
            } else {
                0
            };

            if decoded > 0 {
                let take = decoded.min(output.remaining());
                output.put_slice(&this.scratch[..take]);
                if take < decoded {
                    this.extra.clear();
                    this.extra.extend_from_slice(&this.scratch[take..decoded]);
                    this.extra_off = 0;
                }
                return Poll::Ready(Ok(()));
            }
            if read_len == 0 {
                return Poll::Ready(Ok(()));
            }
        }
    }
}

impl<IO: AsyncWrite + Unpin> AsyncWrite for SessionConn<IO> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        if data.is_empty() {
            return Poll::Ready(Ok(0));
        }
        if !this.hello_pending && this.out_off < this.out.len() {
            ready!(this.poll_drain_out(cx))?;
        }
        let k = data.len().min(WRITE_CHUNK);
        if k == data.len() {
            this.enc.append_blurred(&mut this.out, data);
        } else {
            this.enc.append(&mut this.out, &data[..k]);
        }
        this.hello_pending = false;
        // Push immediately if the carrier is writable so single-shot writes without
        // explicit flush make immediate progress.
        let _ = this.poll_drain_out(cx)?;
        Poll::Ready(Ok(k))
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if !this.hello_pending {
            ready!(this.poll_drain_out(cx))?;
        }
        Pin::new(&mut this.inner).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if !this.hello_pending {
            ready!(this.poll_drain_out(cx))?;
        }
        Pin::new(&mut this.inner).poll_shutdown(cx)
    }
}
