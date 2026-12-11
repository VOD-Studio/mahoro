//! Body framing shared by the split HTTPMask client and server.

use std::borrow::Cow;
use std::fmt;
use std::io::{self, Write as _};
use std::pin::Pin;
use std::task::{Context, Poll, ready};

use base64::Engine as _;
use base64::alphabet;
use base64::engine::general_purpose::{GeneralPurpose, PAD};
use bytes::{Bytes, BytesMut};
use tokio::io::{AsyncBufRead, AsyncBufReadExt, AsyncRead, AsyncReadExt, ReadBuf, Take};

#[cfg(test)]
mod tests;

pub const STREAM_EOF_HEADER: &str = "X-Sudoku-Stream-EOF";
pub const PULL_CHUNK_BYTES: usize = 32 * 1024;
const MAX_UPLOAD_BYTES: usize = 1 << 20;
const STREAM_BATCH_BYTES: usize = 256 * 1024;
const POLL_BATCH_BYTES: usize = 64 * 1024;
const POLL_UPLOAD_LINE_BYTES: usize = 16 * 1024;
const POLL_SCANNER_LIMIT: usize = 64 * 1024;
const HTTP_LINE_LIMIT: usize = 4096;
const POLL_NEWLINE_CHUNK: &[u8] = b"1\r\n\n\r\n";
const GO_BASE64: GeneralPurpose = GeneralPurpose::new(
    &alphabet::STANDARD,
    PAD.with_decode_allow_trailing_bits(true),
);

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SplitMode {
    Stream,
    Poll,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PullEnd {
    Normal,
    Idle,
    Eof,
}

impl SplitMode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Stream => "stream",
            Self::Poll => "poll",
        }
    }

    pub fn upload_content_type(self) -> &'static str {
        match self {
            Self::Stream => "application/octet-stream",
            Self::Poll => "text/plain",
        }
    }

    pub fn max_batch_bytes(self) -> usize {
        match self {
            Self::Stream => STREAM_BATCH_BYTES,
            Self::Poll => POLL_BATCH_BYTES,
        }
    }

    pub fn max_upload_line_bytes(self) -> usize {
        match self {
            Self::Stream => usize::MAX,
            Self::Poll => POLL_UPLOAD_LINE_BYTES,
        }
    }

    pub fn encoded_len(self, payload_len: usize) -> usize {
        match self {
            Self::Stream => payload_len,
            Self::Poll => base64_len(payload_len).saturating_add(1),
        }
    }

    pub fn append_upload(self, dst: &mut Vec<u8>, payload: &[u8]) {
        match self {
            Self::Stream => dst.extend_from_slice(payload),
            Self::Poll => {
                append_base64(dst, payload);
                dst.push(b'\n');
            }
        }
    }

    /// Encodes one complete HTTP downlink frame, including its chunk boundaries.
    pub fn append_pull_frame(self, dst: &mut Vec<u8>, payload: &[u8]) {
        match self {
            Self::Stream => append_chunk(dst, payload),
            Self::Poll => {
                append_chunk_head(dst, base64_len(payload.len()));
                append_base64(dst, payload);
                dst.extend_from_slice(b"\r\n");
                dst.extend_from_slice(POLL_NEWLINE_CHUNK);
            }
        }
    }

    pub fn pull_end(self, end: PullEnd) -> &'static [u8] {
        match (self, end) {
            (_, PullEnd::Eof) => b"0\r\nX-Sudoku-Stream-EOF: 1\r\n\r\n",
            (Self::Poll, PullEnd::Idle) => b"1\r\n\n\r\n0\r\n\r\n",
            _ => b"0\r\n\r\n",
        }
    }

    /// Reads one decoded HTTP upload body. The reference rejects oversize raw
    /// uploads and decodes only the first MiB of an encoded poll upload.
    pub async fn read_upload(
        self,
        body: &mut (impl AsyncRead + Unpin),
        declared_len: Option<u64>,
    ) -> Result<Vec<u8>, UploadError> {
        let capacity =
            declared_len.map_or(4096, |n| (n.min(STREAM_BATCH_BYTES as u64) as usize) + 1);
        let max = MAX_UPLOAD_BYTES + usize::from(self == Self::Stream);
        let mut received = Vec::with_capacity(capacity);
        body.take(max as u64).read_to_end(&mut received).await?;
        match self {
            Self::Stream if received.len() > MAX_UPLOAD_BYTES => Err(UploadError::TooLarge),
            Self::Stream => Ok(received),
            Self::Poll => {
                let mut decoded = Vec::with_capacity(received.len() / 4 * 3);
                for line in received.split(|&b| b == b'\n') {
                    decode_base64(trim_space(line), &mut decoded)?;
                }
                Ok(decoded)
            }
        }
    }

    pub fn pull_decoder(self) -> PullDecoder {
        PullDecoder {
            mode: self,
            line: Vec::new(),
        }
    }
}

#[derive(Debug)]
pub enum UploadError {
    TooLarge,
    Body(io::Error),
}

impl From<io::Error> for UploadError {
    fn from(error: io::Error) -> Self {
        Self::Body(error)
    }
}

impl fmt::Display for UploadError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TooLarge => f.write_str("upload too large"),
            Self::Body(error) => error.fmt(f),
        }
    }
}

impl std::error::Error for UploadError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::TooLarge => None,
            Self::Body(error) => Some(error),
        }
    }
}

/// Maintains the line buffer over fragmented poll responses. The reader supplies
/// decoded HTTP body bytes, so it may wrap a stock client or a raw chunk decoder.
pub struct PullDecoder {
    mode: SplitMode,
    line: Vec<u8>,
}

impl PullDecoder {
    pub async fn read_next(
        &mut self,
        body: &mut (impl AsyncBufRead + Unpin),
    ) -> io::Result<Option<Bytes>> {
        if self.mode == SplitMode::Stream {
            let mut data = BytesMut::with_capacity(PULL_CHUNK_BYTES);
            let count = body.read_buf(&mut data).await?;
            return Ok((count != 0).then(|| data.freeze()));
        }
        loop {
            let limit = POLL_SCANNER_LIMIT - self.line.len();
            let count = (&mut *body)
                .take(limit as u64)
                .read_until(b'\n', &mut self.line)
                .await?;
            if self.line.is_empty() {
                return Ok(None);
            }
            let line = if let Some(line) = self.line.strip_suffix(b"\n") {
                line
            } else if self.line.len() == POLL_SCANNER_LIMIT {
                return Err(invalid("bufio.Scanner: token too long"));
            } else {
                &self.line
            };
            let line = line.strip_suffix(b"\r").unwrap_or(line);
            if !line.is_empty() {
                let mut payload = Vec::with_capacity(line.len() / 4 * 3);
                decode_base64(line, &mut payload).map_err(|e| invalid(format!("decode: {e}")))?;
                self.line.clear();
                return Ok(Some(payload.into()));
            }
            self.line.clear();
            if count == 0 {
                return Ok(None);
            }
        }
    }
}

fn base64_len(length: usize) -> usize {
    length.div_ceil(3).saturating_mul(4)
}

fn append_base64(dst: &mut Vec<u8>, payload: &[u8]) {
    let start = dst.len();
    dst.resize(start + base64_len(payload.len()), 0);
    // INFALLIBLE: output is exactly the padded base64 length.
    GO_BASE64
        .encode_slice(payload, &mut dst[start..])
        .expect("base64 output capacity");
}

fn decode_base64(input: &[u8], output: &mut Vec<u8>) -> io::Result<()> {
    let normalized = if input.contains(&b'\r') || input.contains(&b'\n') {
        Cow::Owned(
            input
                .iter()
                .copied()
                .filter(|byte| !base64_break(*byte))
                .collect(),
        )
    } else {
        Cow::Borrowed(input)
    };
    GO_BASE64.decode_vec(&normalized, output).map_err(|_| {
        let offset = invalid_base64_offset(input);
        invalid(format!("illegal base64 data at input byte {offset}"))
    })
}

fn base64_break(byte: u8) -> bool {
    matches!(byte, b'\r' | b'\n')
}

fn invalid_base64_offset(input: &[u8]) -> usize {
    let mut significant = input
        .iter()
        .copied()
        .enumerate()
        .filter(|&(_, byte)| !base64_break(byte));
    let mut digits = 0;
    while let Some((index, byte)) = significant.next() {
        match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'+' | b'/' => {
                digits = (digits + 1) % 4;
            }
            b'=' if digits >= 2 => {
                if digits == 2 {
                    match significant.next() {
                        None => return input.len(),
                        Some((index, byte)) if byte != b'=' => return index - 1,
                        _ => {}
                    }
                }
                return significant.next().map_or(input.len(), |(index, _)| index);
            }
            _ => return index,
        }
    }
    input.len() - digits
}

fn trim_space(mut data: &[u8]) -> &[u8] {
    fn is_space(codepoint: &[u8]) -> bool {
        str::from_utf8(codepoint)
            .ok()
            .and_then(|text| text.chars().next())
            .is_some_and(char::is_whitespace)
    }

    while let Some(&first) = data.first() {
        let width = match first {
            0..=0x7f => 1,
            0xc2..=0xdf => 2,
            0xe0..=0xef => 3,
            0xf0..=0xf4 => 4,
            _ => break,
        };
        if !data.get(..width).is_some_and(is_space) {
            break;
        }
        data = &data[width..];
    }
    while !data.is_empty() {
        let width = data
            .iter()
            .rev()
            .take(4)
            .take_while(|&&b| b & 0xc0 == 0x80)
            .count()
            + 1;
        if width > data.len() || !is_space(&data[data.len() - width..]) {
            break;
        }
        data = &data[..data.len() - width];
    }
    data
}

pub fn upload_url(push_url: &str, sequence: u64) -> String {
    let (base, query) = push_url.split_once('?').unwrap_or((push_url, ""));
    format!("{base}?seq={sequence}&{query}")
}

pub fn parse_sequence(raw: &str) -> io::Result<u64> {
    let raw = raw.trim();
    if raw.is_empty() {
        return Err(invalid("missing upload sequence"));
    }
    if raw.bytes().all(|byte| byte.is_ascii_digit())
        && let Ok(sequence) = raw.parse::<u64>()
        && sequence != 0
    {
        return Ok(sequence);
    }
    Err(invalid("invalid upload sequence"))
}

pub fn append_chunk(dst: &mut Vec<u8>, data: &[u8]) {
    append_chunk_head(dst, data.len());
    dst.extend_from_slice(data);
    dst.extend_from_slice(b"\r\n");
}

fn append_chunk_head(dst: &mut Vec<u8>, size: usize) {
    // INFALLIBLE: writing to a Vec never produces an I/O error.
    write!(dst, "{size:x}\r\n").expect("write chunk length to Vec");
}

fn invalid(message: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message.into())
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RequestBody {
    Fixed(u64),
    Chunked,
    Raw,
}

impl RequestBody {
    pub fn from_headers(transfer_encoding: &str, content_length: &str) -> io::Result<Self> {
        if transfer_encoding.to_ascii_lowercase().contains("chunked") {
            return Ok(Self::Chunked);
        }
        let length = content_length.trim();
        if length.is_empty() {
            return Ok(Self::Raw);
        }
        let length = length
            .parse::<i64>()
            .ok()
            .and_then(|length| u64::try_from(length).ok())
            .ok_or_else(|| invalid("invalid content-length"))?;
        Ok(Self::Fixed(length))
    }

    pub fn declared_len(self) -> Option<u64> {
        match self {
            Self::Fixed(length) => Some(length),
            _ => None,
        }
    }

    pub fn reader<R: AsyncBufRead>(self, inner: R) -> BodyReader<R> {
        match self {
            Self::Fixed(length) => BodyReader::Fixed(inner.take(length)),
            Self::Chunked => BodyReader::Chunked(ChunkedReader::new(inner)),
            Self::Raw => BodyReader::Raw(inner),
        }
    }
}

pub enum BodyReader<R> {
    Fixed(Take<R>),
    Chunked(ChunkedReader<R>),
    Raw(R),
}

impl<R: AsyncRead> BodyReader<R> {
    pub fn get_mut(&mut self) -> &mut R {
        match self {
            Self::Fixed(reader) => reader.get_mut(),
            Self::Chunked(reader) => &mut reader.inner,
            Self::Raw(reader) => reader,
        }
    }

    pub fn into_inner(self) -> R {
        match self {
            Self::Fixed(reader) => reader.into_inner(),
            Self::Chunked(reader) => reader.into_inner(),
            Self::Raw(reader) => reader,
        }
    }
}

impl<R: AsyncBufRead + Unpin> AsyncRead for BodyReader<R> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        output: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Fixed(reader) => Pin::new(reader).poll_read(cx, output),
            Self::Chunked(reader) => Pin::new(reader).poll_read(cx, output),
            Self::Raw(reader) => Pin::new(reader).poll_read(cx, output),
        }
    }
}

/// Exposes body bytes from raw HTTP chunks without allocating for chunk data.
/// Upload readers stop at the last chunk, leaving trailers in the carrier.
pub struct ChunkedReader<R> {
    inner: R,
    phase: ChunkPhase,
    line: Vec<u8>,
    excess: u64,
    trailers: Option<Trailers>,
    failure: Option<(io::ErrorKind, String)>,
}

#[derive(Clone, Copy)]
enum ChunkPhase {
    Size,
    Data(u64),
    Footer { read: usize, valid: bool },
    Trailers,
    Done,
}

#[derive(Default)]
struct Trailers {
    bytes: usize,
    saw_eof: bool,
    stream_eof: bool,
}

impl<R> ChunkedReader<R> {
    pub fn new(inner: R) -> Self {
        Self {
            inner,
            phase: ChunkPhase::Size,
            line: Vec::new(),
            excess: 0,
            trailers: None,
            failure: None,
        }
    }

    /// Use for raw client downlinks. A stock HTTP client can instead inspect
    /// STREAM_EOF_HEADER from its own parsed trailers.
    pub fn with_trailers(inner: R) -> Self {
        let mut reader = Self::new(inner);
        reader.trailers = Some(Trailers::default());
        reader
    }

    pub fn stream_eof(&self) -> bool {
        matches!(self.phase, ChunkPhase::Done)
            && self.trailers.as_ref().is_some_and(|state| state.stream_eof)
    }

    pub fn into_inner(self) -> R {
        self.inner
    }
}

impl<R: AsyncBufRead + Unpin> ChunkedReader<R> {
    fn poll_metadata(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        loop {
            match self.phase {
                ChunkPhase::Size => {
                    ready!(poll_line(
                        cx,
                        &mut self.inner,
                        &mut self.line,
                        HTTP_LINE_LIMIT
                    ))?;
                    let line = chunk_line_content(&self.line)?;
                    let length = chunk_length(line)?;
                    // The reference bounds framing overhead per chunk.
                    self.excess = (self.excess + line.len() as u64 + 2)
                        .saturating_sub(16)
                        .saturating_sub(length.saturating_mul(2));
                    self.line.clear();
                    self.phase = if length == 0 {
                        if self.trailers.is_some() {
                            ChunkPhase::Trailers
                        } else {
                            ChunkPhase::Done
                        }
                    } else {
                        if self.excess > 16 * 1024 {
                            return Poll::Ready(Err(invalid(
                                "chunked encoding contains too much non-data",
                            )));
                        }
                        ChunkPhase::Data(length)
                    };
                }
                ChunkPhase::Footer { read, valid } => {
                    let mut raw = Pin::new(&mut self.inner);
                    let data = ready!(raw.as_mut().poll_fill_buf(cx))?;
                    if data.is_empty() {
                        return Poll::Ready(Err(truncated()));
                    }
                    let amount = data.len().min(2 - read);
                    let valid = valid && data[..amount] == b"\r\n"[read..read + amount];
                    raw.consume(amount);
                    self.phase = if read + amount < 2 {
                        ChunkPhase::Footer {
                            read: read + amount,
                            valid,
                        }
                    } else if valid {
                        ChunkPhase::Size
                    } else {
                        return Poll::Ready(Err(invalid("malformed chunked encoding")));
                    };
                }
                ChunkPhase::Trailers => {
                    let trailers = self.trailers.as_mut().expect("trailer mode");
                    let limit = HTTP_LINE_LIMIT - trailers.bytes;
                    ready!(poll_line(cx, &mut self.inner, &mut self.line, limit))?;
                    trailers.bytes += self.line.len();
                    let line = chunk_line_content(&self.line)?;
                    if line.is_empty() {
                        self.phase = ChunkPhase::Done;
                    } else if let Some(colon) = line.iter().position(|&byte| byte == b':') {
                        let (name, value) = line.split_at(colon);
                        if !trailers.saw_eof
                            && name.eq_ignore_ascii_case(STREAM_EOF_HEADER.as_bytes())
                        {
                            trailers.saw_eof = true;
                            trailers.stream_eof = trim_space(&value[1..]) == b"1";
                        }
                    } else {
                        return Poll::Ready(Err(invalid("malformed chunked trailer")));
                    }
                    self.line.clear();
                }
                ChunkPhase::Data(_) | ChunkPhase::Done => return Poll::Ready(Ok(())),
            }
        }
    }
}

impl<R: AsyncBufRead + Unpin> AsyncBufRead for ChunkedReader<R> {
    fn poll_fill_buf(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<&[u8]>> {
        let this = self.get_mut();
        if let Some((kind, message)) = &this.failure {
            return Poll::Ready(Err(io::Error::new(*kind, message.clone())));
        }
        if let Err(error) = ready!(this.poll_metadata(cx)) {
            this.failure = Some((error.kind(), error.to_string()));
            return Poll::Ready(Err(error));
        }
        let ChunkPhase::Data(remaining) = this.phase else {
            return Poll::Ready(Ok(&[]));
        };
        let data = ready!(Pin::new(&mut this.inner).poll_fill_buf(cx))?;
        if data.is_empty() {
            return Poll::Ready(Err(truncated()));
        }
        let amount = (data.len() as u64).min(remaining) as usize;
        Poll::Ready(Ok(&data[..amount]))
    }

    fn consume(self: Pin<&mut Self>, amount: usize) {
        let this = self.get_mut();
        if let ChunkPhase::Data(remaining) = this.phase {
            Pin::new(&mut this.inner).consume(amount);
            let remaining = remaining - amount as u64;
            this.phase = if remaining == 0 {
                ChunkPhase::Footer {
                    read: 0,
                    valid: true,
                }
            } else {
                ChunkPhase::Data(remaining)
            };
        }
    }
}

impl<R: AsyncBufRead + Unpin> AsyncRead for ChunkedReader<R> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        output: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if output.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        let data = ready!(self.as_mut().poll_fill_buf(cx))?;
        let amount = data.len().min(output.remaining());
        output.put_slice(&data[..amount]);
        self.consume(amount);
        Poll::Ready(Ok(()))
    }
}

fn poll_line(
    cx: &mut Context<'_>,
    inner: &mut (impl AsyncBufRead + Unpin),
    line: &mut Vec<u8>,
    limit: usize,
) -> Poll<io::Result<()>> {
    let mut inner = Pin::new(inner);
    while line.len() < limit {
        let data = ready!(inner.as_mut().poll_fill_buf(cx))?;
        if data.is_empty() {
            return Poll::Ready(Err(truncated()));
        }
        let amount = data.len().min(limit - line.len());
        let end = data[..amount].iter().position(|&byte| byte == b'\n');
        let take = end.map_or(amount, |end| end + 1);
        line.extend_from_slice(&data[..take]);
        inner.as_mut().consume(take);
        if end.is_some() {
            return Poll::Ready(Ok(()));
        }
    }
    Poll::Ready(Err(invalid("header line too long")))
}

fn chunk_line_content(line: &[u8]) -> io::Result<&[u8]> {
    match line.iter().position(|&byte| byte == b'\r') {
        None => Err(invalid("chunked line ends with bare LF")),
        Some(index) if index + 2 != line.len() => Err(invalid("invalid CR in chunked line")),
        Some(index) => Ok(&line[..index]),
    }
}

fn chunk_length(mut line: &[u8]) -> io::Result<u64> {
    while matches!(line.last(), Some(b' ' | b'\t')) {
        line = &line[..line.len() - 1];
    }
    let length = line.split(|&byte| byte == b';').next().unwrap_or_default();
    if length.is_empty() {
        return Err(invalid("empty hex number for chunk length"));
    }
    let mut value = 0;
    for (index, byte) in length.iter().copied().enumerate() {
        let digit = char::from(byte)
            .to_digit(16)
            .ok_or_else(|| invalid("invalid byte in chunk length"))?;
        if index >= 16 {
            return Err(invalid("http chunk length too large"));
        }
        value = (value << 4) | u64::from(digit);
    }
    Ok(value)
}

fn truncated() -> io::Error {
    io::Error::new(io::ErrorKind::UnexpectedEof, "unexpected EOF")
}
