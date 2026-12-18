//! Transparent HTTP `Content-Encoding` decompression and framing normalization.
//!
//! Supports `identity`, `gzip` (`x-gzip`), `deflate` (both RFC 1950 zlib-wrapped and
//! RFC 1951 raw deflate), `br` (Brotli), and `zstd` (Zstandard), including stacked
//! encodings decoded in reverse application order per RFC 9110 §8.4.
//!
//! Every decompression path enforces a strict `max_decompressed_bytes` ceiling so
//! malicious decompression bombs fail cleanly without unbounded memory allocation.

use std::fmt;
use std::io::{self, Read};

use bytes::Bytes;
use flate2::read::{DeflateDecoder, MultiGzDecoder, ZlibDecoder};
use http::header::{
    CONTENT_ENCODING, CONTENT_LENGTH, ETAG, HeaderMap, HeaderName, HeaderValue, TRANSFER_ENCODING,
};

const CONTENT_MD5: HeaderName = HeaderName::from_static("content-md5");
const READ_CHUNK_SIZE: usize = 8192;
const ZSTD_MIN_WINDOW_LIMIT: u64 = 8 * 1024 * 1024;
const ZSTD_MAX_WINDOW_LIMIT: u64 = 64 * 1024 * 1024;

/// Supported HTTP `Content-Encoding` token.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ContentEncoding {
    /// No content coding applied (`identity`).
    Identity,
    /// RFC 1952 gzip (`gzip` / `x-gzip`).
    Gzip,
    /// RFC 1950 zlib-wrapped deflate or RFC 1951 raw deflate (`deflate`).
    Deflate,
    /// RFC 7932 Brotli (`br`).
    Brotli,
    /// RFC 8878 Zstandard (`zstd`).
    Zstd,
}

impl ContentEncoding {
    /// Parses a single `Content-Encoding` token case-insensitively.
    pub fn parse(token: &str) -> Result<Self, CodecError> {
        match token.trim().to_ascii_lowercase().as_str() {
            "identity" => Ok(Self::Identity),
            "gzip" | "x-gzip" => Ok(Self::Gzip),
            "deflate" => Ok(Self::Deflate),
            "br" => Ok(Self::Brotli),
            "zstd" => Ok(Self::Zstd),
            other => Err(CodecError::UnsupportedEncoding(other.to_owned())),
        }
    }
}

/// Errors returned while parsing or decoding `Content-Encoding` payloads.
#[derive(Debug, PartialEq, Eq)]
pub enum CodecError {
    /// `Content-Encoding` header contained invalid UTF-8 or an unrecognized token.
    UnsupportedEncoding(String),
    /// Decompressed output exceeded the configured byte ceiling (decompression bomb guard).
    DecompressedLimitExceeded { limit: usize },
    /// Compressed payload was malformed or truncated.
    DecodeFailed(String),
}

impl fmt::Display for CodecError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnsupportedEncoding(enc) => write!(f, "unsupported Content-Encoding: {enc}"),
            Self::DecompressedLimitExceeded { limit } => {
                write!(f, "decompressed body exceeded limit of {limit} bytes")
            }
            Self::DecodeFailed(msg) => write!(f, "failed to decode HTTP body: {msg}"),
        }
    }
}

impl std::error::Error for CodecError {}

/// Result of inspecting and optionally decoding an HTTP message body.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DecodedBody {
    /// Decoded payload bytes (or the original bytes if no non-identity encoding was present).
    pub bytes: Bytes,
    /// `true` when at least one non-identity `Content-Encoding` layer was decoded.
    pub was_encoded: bool,
}

/// Parses all `Content-Encoding` header values in application order.
///
/// Empty tokens are ignored; `identity` tokens are omitted from the returned list.
pub fn parse_content_encodings(headers: &HeaderMap) -> Result<Vec<ContentEncoding>, CodecError> {
    let mut encodings = Vec::new();
    for value in headers.get_all(CONTENT_ENCODING) {
        let text = value
            .to_str()
            .map_err(|_| CodecError::UnsupportedEncoding("<non-utf8>".to_owned()))?;
        for raw_token in text.split(',') {
            let trimmed = raw_token.trim();
            if trimmed.is_empty() {
                continue;
            }
            let encoding = ContentEncoding::parse(trimmed)?;
            if encoding != ContentEncoding::Identity {
                encodings.push(encoding);
            }
        }
    }
    Ok(encodings)
}

/// Decodes `data` according to the `Content-Encoding` headers in `headers`.
///
/// Stacked encodings are decoded in reverse order (last applied first). Returns
/// [`CodecError::DecompressedLimitExceeded`] if any decoding step produces more than
/// `max_decompressed_bytes`.
pub fn decode_body(
    data: &Bytes,
    headers: &HeaderMap,
    max_decompressed_bytes: usize,
) -> Result<DecodedBody, CodecError> {
    let encodings = parse_content_encodings(headers)?;
    if encodings.is_empty() {
        return Ok(DecodedBody {
            bytes: data.clone(),
            was_encoded: false,
        });
    }
    if data.is_empty() {
        return Ok(DecodedBody {
            bytes: Bytes::new(),
            was_encoded: true,
        });
    }
    let decoded = decode_encodings(data.as_ref(), &encodings, max_decompressed_bytes)?;
    Ok(DecodedBody {
        bytes: Bytes::from(decoded),
        was_encoded: true,
    })
}

/// Decodes `data` through `encodings` (given in application order, decoded in reverse).
pub fn decode_encodings(
    data: &[u8],
    encodings: &[ContentEncoding],
    max_decompressed_bytes: usize,
) -> Result<Vec<u8>, CodecError> {
    let mut current: Option<Vec<u8>> = None;
    for &encoding in encodings.iter().rev() {
        if encoding == ContentEncoding::Identity {
            continue;
        }
        let input = current.as_deref().unwrap_or(data);
        current = Some(decode_with_encoding(
            input,
            encoding,
            max_decompressed_bytes,
        )?);
    }
    Ok(current.unwrap_or_else(|| data.to_vec()))
}

/// Decodes a single `ContentEncoding` layer while enforcing `max_decompressed_bytes`.
pub fn decode_with_encoding(
    data: &[u8],
    encoding: ContentEncoding,
    max_decompressed_bytes: usize,
) -> Result<Vec<u8>, CodecError> {
    match encoding {
        ContentEncoding::Identity => {
            if data.len() > max_decompressed_bytes {
                return Err(CodecError::DecompressedLimitExceeded {
                    limit: max_decompressed_bytes,
                });
            }
            Ok(data.to_vec())
        }
        ContentEncoding::Gzip => read_bounded(MultiGzDecoder::new(data), max_decompressed_bytes),
        ContentEncoding::Deflate => {
            match read_bounded(ZlibDecoder::new(data), max_decompressed_bytes) {
                Ok(out) => Ok(out),
                Err(err @ CodecError::DecompressedLimitExceeded { .. }) => Err(err),
                Err(_) => read_bounded(DeflateDecoder::new(data), max_decompressed_bytes),
            }
        }
        ContentEncoding::Brotli => read_bounded(
            brotli_decompressor::Decompressor::new(data, 4096),
            max_decompressed_bytes,
        ),
        ContentEncoding::Zstd => {
            let window_limit =
                (max_decompressed_bytes as u64).clamp(ZSTD_MIN_WINDOW_LIMIT, ZSTD_MAX_WINDOW_LIMIT);
            let decoder = mahoro_zstd::Decoder::with_window_limit(data, window_limit);
            read_bounded(decoder, max_decompressed_bytes)
        }
    }
}

/// Updates HTTP framing and validator headers after a message body has been mutated.
///
/// Sets `Content-Length` to `new_len`, removes `Transfer-Encoding`, `Content-MD5`, and
/// `ETag` (preventing stale strong/conditional validators), and removes `Content-Encoding`
/// when the mutated payload replaced a previously encoded representation.
pub fn normalize_headers_after_body_mutation(
    headers: &mut HeaderMap,
    new_len: usize,
    decoded: bool,
) {
    if decoded {
        headers.remove(CONTENT_ENCODING);
    }
    headers.remove(TRANSFER_ENCODING);
    headers.remove(&CONTENT_MD5);
    headers.remove(ETAG);
    if let Ok(len_val) = HeaderValue::from_str(&new_len.to_string()) {
        headers.insert(CONTENT_LENGTH, len_val);
    }
}

fn read_bounded<R: Read>(mut reader: R, limit: usize) -> Result<Vec<u8>, CodecError> {
    let mut out = Vec::new();
    let mut chunk = [0u8; READ_CHUNK_SIZE];
    loop {
        match reader.read(&mut chunk) {
            Ok(0) => return Ok(out),
            Ok(n) => {
                let Some(next_len) = out.len().checked_add(n) else {
                    return Err(CodecError::DecompressedLimitExceeded { limit });
                };
                if next_len > limit {
                    return Err(CodecError::DecompressedLimitExceeded { limit });
                }
                out.extend_from_slice(&chunk[..n]);
            }
            Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
            Err(err) => return Err(CodecError::DecodeFailed(err.to_string())),
        }
    }
}

#[cfg(test)]
mod tests {
    use std::io::Write;

    use flate2::Compression;
    use flate2::write::{DeflateEncoder, GzEncoder, ZlibEncoder};

    use super::*;

    fn gzip_compress(data: &[u8]) -> Vec<u8> {
        let mut enc = GzEncoder::new(Vec::new(), Compression::default());
        enc.write_all(data).unwrap();
        enc.finish().unwrap()
    }

    fn zlib_compress(data: &[u8]) -> Vec<u8> {
        let mut enc = ZlibEncoder::new(Vec::new(), Compression::default());
        enc.write_all(data).unwrap();
        enc.finish().unwrap()
    }

    fn raw_deflate_compress(data: &[u8]) -> Vec<u8> {
        let mut enc = DeflateEncoder::new(Vec::new(), Compression::default());
        enc.write_all(data).unwrap();
        enc.finish().unwrap()
    }

    fn brotli_compress(data: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        {
            let mut writer = brotli::CompressorWriter::new(&mut out, 4096, 5, 22);
            writer.write_all(data).unwrap();
        }
        out
    }

    /// Encodes a valid RFC 8878 Zstandard frame using a single raw block (for <= 128 KiB).
    fn zstd_raw_frame(data: &[u8]) -> Vec<u8> {
        assert!(data.len() < (1 << 17));
        let mut frame = Vec::with_capacity(9 + data.len());
        frame.extend_from_slice(&[0x28, 0xb5, 0x2f, 0xfd]);
        // Frame_Header_Descriptor: Single_Segment_Flag = 1, Content_Checksum_Flag = 0,
        // Frame_Content_Size_Flag = 1 (2 bytes FCS, value = size - 256) or 0 (1 byte FCS).
        if data.len() <= 255 {
            frame.push(0x20); // FCS_Flag=0, Single_Segment=1 -> 1-byte FCS
            frame.push(data.len() as u8);
        } else {
            frame.push(0x60); // FCS_Flag=1, Single_Segment=1 -> 2-byte FCS (val + 256)
            let adjusted = (data.len() - 256) as u16;
            frame.extend_from_slice(&adjusted.to_le_bytes());
        }
        // Block_Header (3 bytes LE): Last_Block=1 (bit 0), Block_Type=0 (Raw, bits 1..3),
        // Block_Size = data.len() << 3.
        let header: u32 = 1 | ((data.len() as u32) << 3);
        frame.extend_from_slice(&header.to_le_bytes()[..3]);
        frame.extend_from_slice(data);
        frame
    }

    /// Encodes a valid RFC 8878 Zstandard frame with an RLE block repeating `byte` `repeat` times.
    fn zstd_rle_bomb_frame(byte: u8, repeat: usize) -> Vec<u8> {
        assert!(repeat <= 131_072);
        let mut frame = Vec::new();
        frame.extend_from_slice(&[0x28, 0xb5, 0x2f, 0xfd]);
        // FCS_Flag = 2 (4-byte FCS), Single_Segment = 1 => descriptor 0xA0.
        frame.push(0xA0);
        frame.extend_from_slice(&(repeat as u32).to_le_bytes());
        // Last_Block = 1, Block_Type = 1 (RLE => 0b01 << 1 = 2), Block_Size = repeat << 3.
        let header: u32 = 1 | (1 << 1) | ((repeat as u32) << 3);
        frame.extend_from_slice(&header.to_le_bytes()[..3]);
        frame.push(byte);
        frame
    }

    #[test]
    fn decodes_gzip_deflate_brotli_and_zstd() {
        let payload = b"hello mahoro mitm codec compression payload!";

        for (label, encoded) in [
            ("gzip", gzip_compress(payload)),
            ("x-gzip", gzip_compress(payload)),
            ("deflate", zlib_compress(payload)),
            ("deflate", raw_deflate_compress(payload)),
            ("br", brotli_compress(payload)),
            ("zstd", zstd_raw_frame(payload)),
        ] {
            let mut headers = HeaderMap::new();
            headers.insert(CONTENT_ENCODING, HeaderValue::from_str(label).unwrap());
            let decoded = decode_body(&Bytes::from(encoded), &headers, 4096)
                .unwrap_or_else(|e| panic!("decode {label} failed: {e}"));
            assert!(decoded.was_encoded, "expected was_encoded for {label}");
            assert_eq!(decoded.bytes.as_ref(), payload, "mismatch for {label}");
        }
    }

    #[test]
    fn decodes_stacked_content_encodings_in_reverse_order() {
        let payload = b"stacked encodings payload";
        // Applied gzip first, then brotli -> header: "gzip, br"
        let gz = gzip_compress(payload);
        let gz_then_br = brotli_compress(&gz);

        let mut headers = HeaderMap::new();
        headers.insert(CONTENT_ENCODING, HeaderValue::from_static("gzip, br"));
        let decoded = decode_body(&Bytes::from(gz_then_br), &headers, 4096).unwrap();
        assert!(decoded.was_encoded);
        assert_eq!(decoded.bytes.as_ref(), payload);
    }

    #[test]
    fn identity_and_absent_header_return_unencoded() {
        let payload = Bytes::from_static(b"plain text");
        let empty = HeaderMap::new();
        let res = decode_body(&payload, &empty, 4096).unwrap();
        assert!(!res.was_encoded);
        assert_eq!(res.bytes, payload);

        let mut id = HeaderMap::new();
        id.insert(CONTENT_ENCODING, HeaderValue::from_static("identity"));
        let res = decode_body(&payload, &id, 4096).unwrap();
        assert!(!res.was_encoded);
        assert_eq!(res.bytes, payload);
    }

    #[test]
    fn rejects_decompression_bombs_across_all_codecs() {
        let huge = vec![b'A'; 64 * 1024];
        let limit = 1024;

        let cases = [
            ("gzip", gzip_compress(&huge)),
            ("deflate", zlib_compress(&huge)),
            ("deflate", raw_deflate_compress(&huge)),
            ("br", brotli_compress(&huge)),
            ("zstd", zstd_rle_bomb_frame(b'A', 64 * 1024)),
        ];

        for (label, compressed) in cases {
            assert!(
                compressed.len() < limit,
                "{label} bomb fixture should be smaller than limit"
            );
            let mut headers = HeaderMap::new();
            headers.insert(CONTENT_ENCODING, HeaderValue::from_str(label).unwrap());
            let err = decode_body(&Bytes::from(compressed), &headers, limit).unwrap_err();
            assert_eq!(
                err,
                CodecError::DecompressedLimitExceeded { limit },
                "expected limit error for {label}"
            );
        }
    }

    #[test]
    fn rejects_unsupported_encoding() {
        let mut headers = HeaderMap::new();
        headers.insert(CONTENT_ENCODING, HeaderValue::from_static("compress"));
        let err = decode_body(&Bytes::from_static(b"abc"), &headers, 1024).unwrap_err();
        assert_eq!(err, CodecError::UnsupportedEncoding("compress".to_owned()));
    }

    #[test]
    fn normalizes_framing_and_validator_headers_on_mutation() {
        let mut headers = HeaderMap::new();
        headers.insert(CONTENT_ENCODING, HeaderValue::from_static("gzip"));
        headers.insert(TRANSFER_ENCODING, HeaderValue::from_static("chunked"));
        headers.insert(
            CONTENT_MD5,
            HeaderValue::from_static("Q2hlY2sgSW50ZWdyaXR5IQ=="),
        );
        headers.insert(ETAG, HeaderValue::from_static("\"v1-strong\""));
        headers.insert(CONTENT_LENGTH, HeaderValue::from_static("12"));

        normalize_headers_after_body_mutation(&mut headers, 42, true);

        assert!(headers.get(CONTENT_ENCODING).is_none());
        assert!(headers.get(TRANSFER_ENCODING).is_none());
        assert!(headers.get(&CONTENT_MD5).is_none());
        assert!(headers.get(ETAG).is_none());
        assert_eq!(headers.get(CONTENT_LENGTH).unwrap(), "42");
    }
}
