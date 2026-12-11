//! Sudoku wire layouts and obfuscation.

use std::io;
use std::ops::Range;
use std::pin::Pin;
use std::task::{Context, Poll, ready};

use mahoro_common::buffer_pool::PooledBuffer;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

mod codec;
mod go_shuffle;
mod table;

#[cfg(test)]
mod tests;

use codec::{Decoder, Encoder, Kind, MAX_WIRE_BYTES};
pub use table::{AsciiMode, Table};

const SMALL_READ: usize = 512;
const SMALL_WRITE: usize = 2048;
// The AEAD layer writes a u16 length followed by the complete record body.
const MAX_WRITE_INPUT: usize = u16::MAX as usize + 2;

/// Obfuscates Sudoku traffic with independent layouts for the two directions.
///
/// Writes can buffer a record. Flush before switching the downlink table or
/// waiting for the peer to answer a written message.
pub struct ObfsStream<IO> {
    inner: IO,
    receive_table: Table,
    send_table: Table,
    reader: Reader,
    decoder: Decoder,
    writer: Writer,
}

impl<IO> ObfsStream<IO> {
    pub fn client(
        inner: IO,
        table: Table,
        padding_min: i32,
        padding_max: i32,
        pure_downlink: bool,
    ) -> Self {
        let downlink = table.opposite_direction();
        let receive_kind = downlink_kind(pure_downlink);
        Self {
            inner,
            receive_table: downlink,
            writer: Writer::new(Kind::Pure, &table, padding_min, padding_max),
            send_table: table,
            reader: Reader::new(false),
            decoder: Decoder::new(receive_kind),
        }
    }

    pub fn server(
        inner: IO,
        table: Table,
        padding_min: i32,
        padding_max: i32,
        pure_downlink: bool,
        record: bool,
    ) -> Self {
        let downlink = table.opposite_direction();
        Self {
            inner,
            receive_table: table,
            writer: Writer::new(
                downlink_kind(pure_downlink),
                &downlink,
                padding_min,
                padding_max,
            ),
            send_table: downlink,
            reader: Reader::new(record),
            decoder: Decoder::new(Kind::Pure),
        }
    }

    /// Changes the server's downlink after the client's table hint is known.
    pub fn replace_server_table(
        &mut self,
        table: Table,
        padding_min: i32,
        padding_max: i32,
        pure_downlink: bool,
    ) -> io::Result<()> {
        if !self.writer.pending.is_empty() || self.writer.tail.is_some() || self.writer.closing {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "switch downlink writer failed",
            ));
        }
        self.send_table = table.opposite_direction();
        self.writer = Writer::new(
            downlink_kind(pure_downlink),
            &self.send_table,
            padding_min,
            padding_max,
        );
        Ok(())
    }

    /// Returns the raw consumed bytes plus unread bytes already taken from the carrier.
    pub fn buffered_and_recorded(&self) -> Vec<u8> {
        self.reader
            .recorded
            .clone()
            .unwrap_or_else(|| self.reader.pending().to_vec())
    }

    pub fn stop_recording(&mut self) {
        self.reader.recorded = None;
    }

    pub fn into_inner(self) -> IO {
        self.inner
    }
}

fn downlink_kind(pure_downlink: bool) -> Kind {
    if pure_downlink {
        Kind::Pure
    } else {
        Kind::Packed
    }
}

struct Reader {
    small: [u8; SMALL_READ],
    large: Option<PooledBuffer>,
    pending: Range<usize>,
    was_full: bool,
    recorded: Option<Vec<u8>>,
}

impl Reader {
    fn new(record: bool) -> Self {
        Self {
            small: [0; SMALL_READ],
            large: None,
            pending: 0..0,
            was_full: false,
            recorded: record.then(Vec::new),
        }
    }

    fn pending(&self) -> &[u8] {
        let wire = self.large.as_deref().unwrap_or(&self.small);
        &wire[self.pending.clone()]
    }

    fn discard(&mut self, count: usize) {
        self.pending.start += count;
        if self.pending.is_empty() && !self.was_full {
            self.large = None;
            self.pending = 0..0;
        }
    }

    fn poll_fill<IO: AsyncRead + Unpin>(
        &mut self,
        cx: &mut Context<'_>,
        inner: &mut IO,
    ) -> Poll<io::Result<()>> {
        if self.was_full && self.large.is_none() {
            self.large = Some(PooledBuffer::new(MAX_WIRE_BYTES));
        }
        let target = self.large.as_deref_mut().unwrap_or(&mut self.small);
        let mut wire = ReadBuf::new(target);
        ready!(Pin::new(inner).poll_read(cx, &mut wire))?;
        let len = wire.filled().len();
        self.was_full = len == wire.capacity();
        if let Some(recorded) = &mut self.recorded {
            recorded.extend_from_slice(wire.filled());
        }
        self.pending = 0..len;
        if len == 0 {
            self.large = None;
        }
        Poll::Ready(Ok(()))
    }
}

impl<IO: AsyncRead + Unpin> AsyncRead for ObfsStream<IO> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        output: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if output.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        let this = self.get_mut();
        let mut consumed = 0;
        loop {
            if this.reader.pending.is_empty() {
                ready!(this.reader.poll_fill(cx, &mut this.inner))?;
                if this.reader.pending.is_empty() {
                    this.decoder.end_of_input();
                    return Poll::Ready(Ok(()));
                }
            }
            let output_len = output.remaining().min(this.reader.pending.len());
            let (decoded, result) = this.decoder.decode(
                &this.receive_table,
                this.reader.pending(),
                output.initialize_unfilled_to(output_len),
            );
            this.reader.discard(decoded);
            let decoded_bytes = result?;
            if decoded_bytes != 0 {
                output.advance(decoded_bytes);
                return Poll::Ready(Ok(()));
            }
            consumed += decoded;
            if consumed >= MAX_WIRE_BYTES {
                cx.waker().wake_by_ref();
                return Poll::Pending;
            }
        }
    }
}

struct Writer {
    encoder: Encoder,
    small: Option<Box<[u8; SMALL_WRITE]>>,
    large: Option<PooledBuffer>,
    pending: Range<usize>,
    tail: Option<PooledBuffer>,
    tail_read: usize,
    closing: bool,
}

impl Writer {
    fn new(kind: Kind, table: &Table, min: i32, max: i32) -> Self {
        Self {
            encoder: Encoder::new(kind, table.layout(), min, max),
            small: None,
            large: None,
            pending: 0..0,
            tail: None,
            tail_read: 0,
            closing: false,
        }
    }

    fn queue(&mut self, input: &[u8], table: &Table) {
        let chunk = input.len().min(self.encoder.batch_limit());
        self.encode(&input[..chunk], table, true, chunk == input.len());
        if chunk != input.len() {
            let mut tail = PooledBuffer::new(input.len() - chunk);
            tail.copy_from_slice(&input[chunk..]);
            self.tail = Some(tail);
        }
    }

    fn encode(&mut self, plain: &[u8], table: &Table, first: bool, last: bool) {
        let capacity = self.encoder.capacity(plain.len());
        let out: &mut [u8] = if capacity <= SMALL_WRITE {
            self.large = None;
            &mut **self.small.get_or_insert_with(|| Box::new([0; SMALL_WRITE]))
        } else {
            &mut *self
                .large
                .get_or_insert_with(|| PooledBuffer::new(MAX_WIRE_BYTES))
        };
        self.pending = 0..self.encoder.encode(plain, table, out, first, last);
    }

    fn poll_drain<IO: AsyncWrite + Unpin>(
        &mut self,
        cx: &mut Context<'_>,
        inner: &mut IO,
        table: &Table,
    ) -> Poll<io::Result<()>> {
        loop {
            if !self.pending.is_empty() {
                // Nonempty pending ranges always belong to one of the two buffers.
                let wire = self
                    .large
                    .as_deref()
                    .or_else(|| self.small.as_deref().map(|buf| &buf[..]))
                    .expect("queued Sudoku wire bytes");
                let count =
                    ready!(Pin::new(&mut *inner).poll_write(cx, &wire[self.pending.clone()]))?;
                if count == 0 {
                    return Poll::Ready(Err(io::ErrorKind::WriteZero.into()));
                }
                self.pending.start += count;
                continue;
            }
            let Some(tail) = self.tail.take() else {
                self.large = None;
                return Poll::Ready(Ok(()));
            };
            let end = (self.tail_read + self.encoder.batch_limit()).min(tail.len());
            self.encode(&tail[self.tail_read..end], table, false, end == tail.len());
            if end < tail.len() {
                self.tail_read = end;
                self.tail = Some(tail);
            } else {
                self.tail_read = 0;
            }
        }
    }
}

impl<IO: AsyncWrite + Unpin> AsyncWrite for ObfsStream<IO> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        input: &[u8],
    ) -> Poll<io::Result<usize>> {
        if input.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let this = self.get_mut();
        if this.writer.closing {
            return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
        }
        ready!(
            this.writer
                .poll_drain(cx, &mut this.inner, &this.send_table)
        )?;
        let count = input.len().min(MAX_WRITE_INPUT);
        this.writer.queue(&input[..count], &this.send_table);
        Poll::Ready(Ok(count))
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        ready!(
            this.writer
                .poll_drain(cx, &mut this.inner, &this.send_table)
        )?;
        Pin::new(&mut this.inner).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        ready!(
            this.writer
                .poll_drain(cx, &mut this.inner, &this.send_table)
        )?;
        if !this.writer.closing {
            this.writer.closing = true;
            if let Some(byte) = this.writer.encoder.close_padding() {
                let buffer = this
                    .writer
                    .small
                    .get_or_insert_with(|| Box::new([0; SMALL_WRITE]));
                buffer[0] = byte;
                this.writer.pending = 0..1;
                ready!(
                    this.writer
                        .poll_drain(cx, &mut this.inner, &this.send_table)
                )?;
            }
        }
        Pin::new(&mut this.inner).poll_shutdown(cx)
    }
}
