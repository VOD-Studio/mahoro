//! NaiveProxy first-8-frame stream padding and HTTP header negotiation.
//!
//! Ported from `reference/mihomo/listener/naive/padding.go`.

use std::io;
use std::pin::Pin;
use std::task::{Context, Poll, ready};

use http::HeaderMap;
use http::header::{HeaderName, HeaderValue};
use rand::RngExt;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

pub const PADDED_FRAMES: usize = 8;
pub const FRAME_SIZE: usize = 64 << 10;

pub const HEADER_PADDING: HeaderName = HeaderName::from_static("padding");
pub const HEADER_PADDING_TYPE_REQUEST: HeaderName = HeaderName::from_static("padding-type-request");
pub const HEADER_PADDING_TYPE_REPLY: HeaderName = HeaderName::from_static("padding-type-reply");

/// Negotiates NaiveProxy padding from request headers and populates response headers.
///
/// Returns `Some(true)` if padding is enabled, `Some(false)` if disabled, or
/// `None` if `Padding-Type-Request` contains an unsupported or empty first token.
pub fn negotiate_padding(request: &HeaderMap, response: &mut HeaderMap) -> Option<bool> {
    let padded = if let Some(first_header) = request.get(&HEADER_PADDING_TYPE_REQUEST) {
        let raw = first_header.to_str().ok()?;
        let first = raw.split(',').next().unwrap_or("").trim();
        match first {
            "1" => {
                response.insert(HEADER_PADDING_TYPE_REPLY, HeaderValue::from_static("1"));
                true
            }
            "0" => {
                response.insert(HEADER_PADDING_TYPE_REPLY, HeaderValue::from_static("0"));
                false
            }
            _ => return None,
        }
    } else {
        request.contains_key(&HEADER_PADDING)
    };
    if padded {
        let value = HeaderValue::from_str(&padding_header()).expect("ASCII padding header");
        response.insert(HEADER_PADDING, value);
    }
    Some(padded)
}

/// Generates a non-Huffman-compressible NaiveProxy `Padding` header value.
///
/// The first 16 symbols carry 64 random bits from `!#$()+<>?@[]^`{}` followed by
/// 14 to 46 `~` characters (total length 30..=62).
#[must_use]
pub fn padding_header() -> String {
    const SYMBOLS: &[u8; 16] = b"!#$()+<>?@[]^`{}";
    let mut rng = rand::rng();
    let mut bits: u64 = rng.random();
    let mut buf = [0u8; 62];
    for slot in &mut buf[..16] {
        *slot = SYMBOLS[(bits & 15) as usize];
        bits >>= 4;
    }
    let len = 30 + rng.random_range(0..33);
    buf[16..len].fill(b'~');
    String::from_utf8(buf[..len].to_vec()).expect("ASCII padding header")
}

/// Bidirectional stream applying NaiveProxy padding independently to the first
/// [`PADDED_FRAMES`] frames in each direction before switching to raw pass-through.
pub struct PaddingStream<IO> {
    inner: IO,
    read_frames: usize,
    header: [u8; 3],
    header_len: usize,
    payload: usize,
    skip: usize,

    written_frames: usize,
    pending_frame: Vec<u8>,
    pending_pos: usize,
    write_broken: bool,
}

impl<IO> PaddingStream<IO> {
    #[must_use]
    pub fn new(inner: IO) -> Self {
        Self {
            inner,
            read_frames: 0,
            header: [0; 3],
            header_len: 0,
            payload: 0,
            skip: 0,
            written_frames: 0,
            pending_frame: Vec::new(),
            pending_pos: 0,
            write_broken: false,
        }
    }

    pub fn into_inner(self) -> IO {
        self.inner
    }

    /// Compacts framed bytes in place, retaining only framing state across short reads.
    fn unpad(&mut self, buf: &mut [u8]) -> usize {
        let mut src = 0;
        let mut dst = 0;
        let len = buf.len();
        while src < len {
            if self.payload > 0 {
                let n = (len - src).min(self.payload);
                if dst != src {
                    buf.copy_within(src..src + n, dst);
                }
                dst += n;
                src += n;
                self.payload -= n;
            } else if self.skip > 0 {
                let n = (len - src).min(self.skip);
                src += n;
                self.skip -= n;
            } else if self.read_frames == PADDED_FRAMES {
                let n = len - src;
                if dst != src {
                    buf.copy_within(src..len, dst);
                }
                return dst + n;
            } else {
                let need = 3 - self.header_len;
                let n = (len - src).min(need);
                self.header[self.header_len..self.header_len + n]
                    .copy_from_slice(&buf[src..src + n]);
                src += n;
                self.header_len += n;
                if self.header_len == 3 {
                    self.payload =
                        usize::from(u16::from_be_bytes([self.header[0], self.header[1]]));
                    self.skip = usize::from(self.header[2]);
                    self.read_frames += 1;
                    self.header_len = 0;
                }
            }
        }
        dst
    }
}

impl<IO: AsyncRead + Unpin> AsyncRead for PaddingStream<IO> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        out: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if out.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        while this.read_frames < PADDED_FRAMES || this.payload > 0 || this.skip > 0 {
            let before = out.filled().len();
            ready!(Pin::new(&mut this.inner).poll_read(cx, out))?;
            let read = out.filled().len() - before;
            if read == 0 {
                if this.header_len != 0 || this.payload != 0 || this.skip != 0 {
                    return Poll::Ready(Err(io::Error::from(io::ErrorKind::UnexpectedEof)));
                }
                return Poll::Ready(Ok(()));
            }
            let decoded = this.unpad(&mut out.filled_mut()[before..]);
            out.set_filled(before + decoded);
            if decoded > 0 {
                return Poll::Ready(Ok(()));
            }
        }
        Pin::new(&mut this.inner).poll_read(cx, out)
    }
}

impl<IO: AsyncWrite + Unpin> PaddingStream<IO> {
    fn poll_drain_pending(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if self.write_broken {
            return Poll::Ready(Err(io::Error::from(io::ErrorKind::BrokenPipe)));
        }
        while self.pending_pos < self.pending_frame.len() {
            match Pin::new(&mut self.inner).poll_write(cx, &self.pending_frame[self.pending_pos..])
            {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Ok(0)) => {
                    self.write_broken = true;
                    return Poll::Ready(Err(io::Error::from(io::ErrorKind::WriteZero)));
                }
                Poll::Ready(Ok(n)) => {
                    self.pending_pos += n;
                }
                Poll::Ready(Err(error)) => {
                    self.write_broken = true;
                    return Poll::Ready(Err(error));
                }
            }
        }
        self.pending_frame.clear();
        self.pending_pos = 0;
        Poll::Ready(Ok(()))
    }
}

impl<IO: AsyncWrite + Unpin> AsyncWrite for PaddingStream<IO> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        input: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        if this.write_broken {
            return Poll::Ready(Err(io::Error::from(io::ErrorKind::BrokenPipe)));
        }
        if input.is_empty() {
            return Poll::Ready(Ok(0));
        }
        ready!(this.poll_drain_pending(cx))?;
        if this.written_frames >= PADDED_FRAMES {
            return Pin::new(&mut this.inner).poll_write(cx, input);
        }
        let padding: usize = rand::rng().random_range(0..256);
        let size = input.len().min(FRAME_SIZE - 3 - padding);
        this.pending_frame.clear();
        this.pending_frame.reserve(3 + size + padding);
        this.pending_frame
            .extend_from_slice(&(size as u16).to_be_bytes());
        this.pending_frame.push(padding as u8);
        this.pending_frame.extend_from_slice(&input[..size]);
        this.pending_frame.resize(3 + size + padding, 0);
        this.pending_pos = 0;
        this.written_frames += 1;
        if let Poll::Ready(result) = this.poll_drain_pending(cx) {
            result?;
        }
        Poll::Ready(Ok(size))
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        ready!(this.poll_drain_pending(cx))?;
        Pin::new(&mut this.inner).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        ready!(this.poll_drain_pending(cx))?;
        Pin::new(&mut this.inner).poll_shutdown(cx)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    #[test]
    fn padding_negotiation_matches_reference_cases() {
        let cases = [
            ("plain", None, None, false, false, true),
            ("legacy", None, None, true, true, true),
            ("current", Some("1, 0"), Some("1"), true, true, true),
            ("explicit", Some("1"), Some("1"), false, true, true),
            ("disabled", Some(" 0 , 1"), Some("0"), true, false, true),
            ("unknown", Some("7, 1"), None, true, false, false),
            ("empty-first", Some(", 1"), None, false, false, false),
        ];
        for (name, offer, expected_reply, legacy, expected_padded, expected_valid) in cases {
            let mut req = HeaderMap::new();
            let mut resp = HeaderMap::new();
            if legacy {
                req.insert(HEADER_PADDING, HeaderValue::from_static("legacy"));
            }
            if let Some(offer) = offer {
                req.insert(
                    HEADER_PADDING_TYPE_REQUEST,
                    HeaderValue::from_str(offer).unwrap(),
                );
            }
            let result = negotiate_padding(&req, &mut resp);
            assert_eq!(result.is_some(), expected_valid, "{name}");
            assert_eq!(result.unwrap_or(false), expected_padded, "{name}");
            assert_eq!(
                resp.get(&HEADER_PADDING_TYPE_REPLY)
                    .and_then(|v| v.to_str().ok()),
                expected_reply,
                "{name}"
            );
            if expected_padded {
                let pad = resp.get(&HEADER_PADDING).unwrap().to_str().unwrap();
                assert!((30..=62).contains(&pad.len()), "{name}: {pad}");
                assert!(
                    pad.as_bytes()[..16]
                        .iter()
                        .all(|b| b"!#$()+<>?@[]^`{}".contains(b)),
                    "{name}: {pad}"
                );
                assert!(
                    pad.as_bytes()[16..].iter().all(|&b| b == b'~'),
                    "{name}: {pad}"
                );
            } else {
                assert!(resp.get(&HEADER_PADDING).is_none(), "{name}");
            }
        }
    }

    struct OneByteReader {
        data: Vec<u8>,
        pos: usize,
    }

    impl AsyncRead for OneByteReader {
        fn poll_read(
            mut self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            if self.pos < self.data.len() && buf.remaining() > 0 {
                buf.put_slice(&self.data[self.pos..self.pos + 1]);
                self.pos += 1;
            }
            Poll::Ready(Ok(()))
        }
    }

    #[tokio::test]
    async fn padding_read_handles_empty_frames_fragmentation_and_raw_tail() {
        let mut wire = Vec::new();
        let mut want = Vec::new();
        for (i, &size) in [0usize, 5, 2, 0, 65535, 1023, 1, 4].iter().enumerate() {
            let payload = vec![i as u8; size];
            let padding = if i % 2 == 0 { 0 } else { 255 };
            wire.extend_from_slice(&(size as u16).to_be_bytes());
            wire.push(padding);
            wire.extend_from_slice(&payload);
            wire.extend(std::iter::repeat_n(0xee, usize::from(padding)));
            want.extend_from_slice(&payload);
        }
        wire.extend_from_slice(b"\x00\x01\x02raw");
        want.extend_from_slice(b"\x00\x01\x02raw");

        // Full buffer read
        let mut stream = PaddingStream::new(wire.as_slice());
        let mut got = Vec::new();
        stream.read_to_end(&mut got).await.unwrap();
        assert_eq!(got, want);

        // One-byte wire chunks
        let mut stream = PaddingStream::new(OneByteReader {
            data: wire.clone(),
            pos: 0,
        });
        let mut got = Vec::new();
        stream.read_to_end(&mut got).await.unwrap();
        assert_eq!(got, want);

        // One-byte caller ReadBuf
        let mut stream = PaddingStream::new(wire.as_slice());
        let mut got = Vec::new();
        let mut byte = [0u8; 1];
        while stream.read(&mut byte).await.unwrap() > 0 {
            got.push(byte[0]);
        }
        assert_eq!(got, want);

        // Truncated frames
        for truncated in [
            b"\x00".as_slice(),
            b"\x00\x01".as_slice(),
            b"\x00\x02\x00a".as_slice(),
            b"\x00\x01\x02ab".as_slice(),
        ] {
            let mut stream = PaddingStream::new(truncated);
            let mut out = Vec::new();
            let err = stream.read_to_end(&mut out).await.unwrap_err();
            assert_eq!(err.kind(), io::ErrorKind::UnexpectedEof);
        }
    }

    #[tokio::test]
    async fn padding_write_emits_eight_frames_then_raw_bytes() {
        let mut stream = PaddingStream::new(Vec::<u8>::new());
        let mut want = Vec::new();
        for size in [0usize, 1, 17, 6 * 65536 + 12345, 10] {
            let payload = vec![(size & 0xff) as u8; size];
            stream.write_all(&payload).await.unwrap();
            want.extend_from_slice(&payload);
        }
        stream.flush().await.unwrap();
        let wire = stream.into_inner();
        let mut pos = 0;
        let mut got = Vec::new();
        for _ in 0..8 {
            let size = usize::from(u16::from_be_bytes([wire[pos], wire[pos + 1]]));
            let pad = usize::from(wire[pos + 2]);
            pos += 3;
            assert!(size > 0);
            assert!(3 + size + pad <= FRAME_SIZE);
            got.extend_from_slice(&wire[pos..pos + size]);
            pos += size;
            assert!(wire[pos..pos + pad].iter().all(|&b| b == 0));
            pos += pad;
        }
        got.extend_from_slice(&wire[pos..]);
        assert_eq!(got, want);
    }

    struct FailingWriter;

    impl AsyncWrite for FailingWriter {
        fn poll_write(
            self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            _buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            Poll::Ready(Ok(0))
        }

        fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }

        fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    #[tokio::test]
    async fn padding_write_marks_stream_broken_after_write_zero() {
        let mut stream = PaddingStream::new(FailingWriter);
        let err = stream.write(b"payload").await.unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::WriteZero);
        let err = stream.write(b"again").await.unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::BrokenPipe);
    }
}
