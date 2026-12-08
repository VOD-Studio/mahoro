//! Protocol sniffer for TLS ClientHello SNI, HTTP/1.1 and HTTP/2 hosts, and QUIC Initial SNI.
//!
//! Ported from `reference/mihomo/component/sniffer/` (`tls_sniffer.go`, `http_sniffer.go`,
//! `quic_sniffer.go`, `dispatcher.go`).

mod http2;

use std::borrow::Cow;
use std::fmt;
use std::net::IpAddr;

use aes::Aes128;
use aes::cipher::{BlockCipherEncrypt, KeyInit};
use aes_gcm::Aes128Gcm;
use aes_gcm::aead::{Aead, Payload};
use hkdf::Hkdf;
use sha2::Sha256;

const TLS_RECORD_HEADER_LEN: usize = 5;
const TLS_MAX_PLAINTEXT: usize = 1 << 14;
const TLS_HANDSHAKE_HEADER_LEN: usize = 4;
const TLS_RECORD_TYPE_HANDSHAKE: u8 = 0x16;
const TLS_HANDSHAKE_CLIENT_HELLO: u8 = 0x01;
const TLS_EXT_SERVER_NAME: u16 = 0x0000;
const TLS_SNI_HOST_NAME: u8 = 0x00;

/// Maximum number of wire bytes inspected per TCP stream.
pub const TCP_SNIFF_LIMIT: usize = 64 * 1024;

const QUIC_VERSION_1: u32 = 0x0000_0001;
const QUIC_VERSION_2: u32 = 0x6b33_43cf;

const QUIC_V1_INITIAL_SALT: [u8; 20] = [
    0x38, 0x76, 0x2c, 0xf7, 0xf5, 0x59, 0x34, 0xb3, 0x4d, 0x17, 0x9a, 0xe6, 0xa4, 0xc8, 0x0c, 0xad,
    0xcc, 0xbb, 0x7f, 0x0a,
];
const QUIC_V2_INITIAL_SALT: [u8; 20] = [
    0x0d, 0xed, 0xe3, 0xde, 0xf7, 0x00, 0xa6, 0xdb, 0x81, 0x93, 0x81, 0xbe, 0x6e, 0x26, 0x9d, 0xcb,
    0xf9, 0xbd, 0x2e, 0xd9,
];

const HTTP_METHODS: &[&[u8]] = &[
    b"GET", b"POST", b"HEAD", b"PUT", b"DELETE", b"OPTIONS", b"CONNECT", b"PATCH", b"TRACE",
];

/// Sniffed protocol identity.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SniffProtocol {
    Tls,
    Http,
    Quic,
}

/// Successful protocol sniff outcome.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SniffResult {
    /// Detected protocol.
    pub protocol: SniffProtocol,
    /// Extracted domain hostname (never a bare IP literal).
    pub domain: String,
}

/// Errors returned by protocol sniffers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SniffError {
    /// Input prefix is valid so far, but needs at least `min_bytes` bytes to decide.
    NeedMoreData(usize),
    /// Input does not match the protocol format.
    NotMatched(&'static str),
    /// Extracted host is a bare IP address rather than a domain name.
    HostIsIp,
}

impl fmt::Display for SniffError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NeedMoreData(n) => write!(f, "need at least {n} bytes"),
            Self::NotMatched(msg) => f.write_str(msg),
            Self::HostIsIp => f.write_str("host is ip"),
        }
    }
}

impl std::error::Error for SniffError {}

/// Attempts TCP sniffing (TLS first, then HTTP) on buffered initial bytes.
pub fn sniff_tcp(data: &[u8]) -> Result<SniffResult, SniffError> {
    match sniff_tls(data) {
        Ok(domain) => Ok(SniffResult {
            protocol: SniffProtocol::Tls,
            domain,
        }),
        Err(SniffError::NeedMoreData(n)) => Err(SniffError::NeedMoreData(n)),
        Err(_) => sniff_http(data).map(|domain| SniffResult {
            protocol: SniffProtocol::Http,
            domain,
        }),
    }
}

/// Extracts SNI from a TLS record stream (supports multi-record fragmented ClientHello).
pub fn sniff_tls(data: &[u8]) -> Result<String, SniffError> {
    let mut handshake: Cow<'_, [u8]> = Cow::Borrowed(&[]);
    let mut wire_offset = 0;
    loop {
        let payload_offset = wire_offset + TLS_RECORD_HEADER_LEN;
        let header = data
            .get(wire_offset..payload_offset)
            .ok_or(SniffError::NeedMoreData(payload_offset))?;
        if header[0] != TLS_RECORD_TYPE_HANDSHAKE || header[1] != 3 {
            return Err(SniffError::NotMatched("not TLS header"));
        }
        let record_len = usize::from(u16::from_be_bytes([header[3], header[4]]));
        if record_len == 0 || record_len > TLS_MAX_PLAINTEXT {
            return Err(SniffError::NotMatched("invalid TLS plaintext length"));
        }
        let record_end = payload_offset + record_len;
        let payload_end = data.len().min(record_end);
        let payload = &data[payload_offset..payload_end];
        if wire_offset == 0 {
            handshake = Cow::Borrowed(payload);
        } else {
            handshake.to_mut().extend_from_slice(payload);
        }
        match sniff_client_hello(&handshake) {
            Err(SniffError::NeedMoreData(want)) if payload_end < record_end => {
                let missing = want - handshake.len();
                return Err(SniffError::NeedMoreData(
                    payload_end + missing.min(record_end - payload_end),
                ));
            }
            Err(SniffError::NeedMoreData(_)) => wire_offset = record_end,
            result => return result,
        }
    }
}

/// Extracts SNI directly from a TLS Handshake ClientHello message (starting at `0x01`).
pub fn sniff_client_hello(data: &[u8]) -> Result<String, SniffError> {
    if data.is_empty() {
        return Err(SniffError::NeedMoreData(1));
    }
    if data[0] != TLS_HANDSHAKE_CLIENT_HELLO {
        return Err(SniffError::NotMatched("not client hello"));
    }
    if data.len() < TLS_HANDSHAKE_HEADER_LEN {
        return Err(SniffError::NeedMoreData(TLS_HANDSHAKE_HEADER_LEN));
    }
    let body_len =
        (usize::from(data[1]) << 16) | (usize::from(data[2]) << 8) | usize::from(data[3]);
    let hello_size = TLS_HANDSHAKE_HEADER_LEN + body_len;
    let slice = if data.len() > hello_size {
        &data[..hello_size]
    } else {
        data
    };

    let need = |len: usize| -> Result<(), SniffError> {
        if len > hello_size {
            return Err(SniffError::NotMatched("truncated client hello"));
        }
        if slice.len() < len {
            return Err(SniffError::NeedMoreData(len));
        }
        Ok(())
    };

    let mut offset = TLS_HANDSHAKE_HEADER_LEN + 2 + 32; // legacy_version + random
    need(offset + 1)?;
    let session_id_len = usize::from(slice[offset]);
    if session_id_len > 32 {
        return Err(SniffError::NotMatched("invalid session id length"));
    }
    offset += 1;
    need(offset + session_id_len)?;
    offset += session_id_len;

    need(offset + 2)?;
    let cipher_len = usize::from(u16::from_be_bytes([slice[offset], slice[offset + 1]]));
    if !cipher_len.is_multiple_of(2) {
        return Err(SniffError::NotMatched("odd cipher suites length"));
    }
    offset += 2;
    need(offset + cipher_len)?;
    offset += cipher_len;

    need(offset + 1)?;
    let comp_len = usize::from(slice[offset]);
    offset += 1;
    need(offset + comp_len)?;
    offset += comp_len;

    if offset == hello_size {
        return Err(SniffError::NotMatched("no extensions"));
    }
    need(offset + 2)?;
    let ext_len = usize::from(u16::from_be_bytes([slice[offset], slice[offset + 1]]));
    offset += 2;
    let ext_end = offset + ext_len;
    if ext_end != hello_size {
        return Err(SniffError::NotMatched("extensions length mismatch"));
    }

    while offset < ext_end {
        need(offset + 4)?;
        let ext_type = u16::from_be_bytes([slice[offset], slice[offset + 1]]);
        let len = usize::from(u16::from_be_bytes([slice[offset + 2], slice[offset + 3]]));
        offset += 4;
        if offset + len > ext_end {
            return Err(SniffError::NotMatched("extension overflows client hello"));
        }
        if ext_type == TLS_EXT_SERVER_NAME {
            if let Some(domain) = parse_sni_extension(slice, offset, offset + len, &need)? {
                return Ok(domain);
            }
        } else if offset + len != ext_end {
            need(offset + len)?;
        }
        offset += len;
    }

    Err(SniffError::NotMatched("no SNI extension"))
}

fn parse_sni_extension(
    data: &[u8],
    offset: usize,
    end: usize,
    need: &impl Fn(usize) -> Result<(), SniffError>,
) -> Result<Option<String>, SniffError> {
    if end - offset < 2 {
        return Err(SniffError::NotMatched("short SNI extension"));
    }
    need(offset + 2)?;
    let list_len = usize::from(u16::from_be_bytes([data[offset], data[offset + 1]]));
    let mut pos = offset + 2;
    if pos + list_len != end {
        return Err(SniffError::NotMatched("SNI list length mismatch"));
    }
    while pos < end {
        if end - pos < 3 {
            return Err(SniffError::NotMatched("truncated SNI entry"));
        }
        need(pos + 3)?;
        let name_type = data[pos];
        let name_len = usize::from(u16::from_be_bytes([data[pos + 1], data[pos + 2]]));
        pos += 3;
        if pos + name_len > end {
            return Err(SniffError::NotMatched("truncated SNI entry"));
        }
        need(pos + name_len)?;
        if name_type == TLS_SNI_HOST_NAME {
            let host = std::str::from_utf8(&data[pos..pos + name_len])
                .map_err(|_| SniffError::NotMatched("non-utf8 SNI"))?;
            if host.ends_with('.') {
                return Err(SniffError::NotMatched("SNI has trailing dot"));
            }
            return require_domain_name(host).map(|()| Some(host.to_owned()));
        }
        pos += name_len;
    }
    Ok(None)
}

/// Extracts the request host from an HTTP/1.x or cleartext HTTP/2 prefix.
pub fn sniff_http(data: &[u8]) -> Result<String, SniffError> {
    HttpSniffer::default().sniff(data)
}

/// Tracks HTTP/2 frames and the HPACK table while the prefix of one TCP stream grows.
#[derive(Default)]
pub struct HttpSniffer {
    http2: Option<Box<http2::Probe>>,
}

impl HttpSniffer {
    /// Examines the entire prefix read so far. Call again only when more bytes are requested.
    pub fn sniff(&mut self, data: &[u8]) -> Result<String, SniffError> {
        if data.starts_with(http2::PREFACE) {
            self.http2.get_or_insert_with(Box::default).sniff(data)
        } else if http2::PREFACE.starts_with(data) {
            Err(SniffError::NeedMoreData(data.len() + 1))
        } else {
            sniff_http1(data)
        }
    }
}

fn sniff_http1(data: &[u8]) -> Result<String, SniffError> {
    let Some(space_pos) = data.iter().position(|&b| b == b' ') else {
        if HTTP_METHODS
            .iter()
            .any(|m| data.len() <= m.len() && data.eq_ignore_ascii_case(&m[..data.len()]))
        {
            return Err(SniffError::NeedMoreData(data.len() + 1));
        }
        return Err(SniffError::NotMatched("not an HTTP request"));
    };

    let method = &data[..space_pos];
    if !HTTP_METHODS.iter().any(|m| method.eq_ignore_ascii_case(m)) {
        return Err(SniffError::NotMatched("unknown HTTP method"));
    }

    let Some(crlf_pos) = find_crlf(data) else {
        return Err(SniffError::NeedMoreData(data.len() + 1));
    };
    let req_line = &data[..crlf_pos];
    let after_method = &req_line[space_pos + 1..];
    let Some(uri_end) = after_method.iter().position(|&b| b == b' ') else {
        return Err(SniffError::NotMatched("malformed HTTP request line"));
    };
    let uri = &after_method[..uri_end];
    if uri.is_empty() {
        return Err(SniffError::NotMatched("empty HTTP request URI"));
    }

    if uri[0] != b'/' && uri[0] != b'*' {
        let mut target = uri;
        if let Some(scheme_pos) = find_bytes(target, b"://") {
            target = &target[scheme_pos + 3..];
        }
        if let Some(end) = target
            .iter()
            .position(|&b| b == b'/' || b == b'?' || b == b'#')
        {
            target = &target[..end];
        }
        if let Some(at) = target.iter().position(|&b| b == b'@') {
            target = &target[at + 1..];
        }
        if let Ok(s) = std::str::from_utf8(target) {
            return validate_domain_host(strip_port(s));
        }
    }

    // Parse headers looking for `Host:`.
    let mut rest = &data[crlf_pos + 2..];
    while let Some(line_end) = find_crlf(rest) {
        let line = &rest[..line_end];
        if line.is_empty() {
            return Err(SniffError::NotMatched("no Host header in HTTP request"));
        }
        if line.len() >= 5 && line[..5].eq_ignore_ascii_case(b"host:") {
            let val = std::str::from_utf8(&line[5..])
                .map_err(|_| SniffError::NotMatched("non-utf8 Host header"))?
                .trim();
            return validate_domain_host(strip_port(val));
        }
        rest = &rest[line_end + 2..];
    }

    Err(SniffError::NeedMoreData(data.len() + 1))
}

/// Extracts SNI from a QUIC v1 (RFC 9000/9001) or QUIC v2 (RFC 9369) Initial UDP packet.
pub fn sniff_quic(packet: &[u8]) -> Result<String, SniffError> {
    if packet.len() < 12 {
        return Err(SniffError::NotMatched("short QUIC packet"));
    }
    let first = packet[0];
    // Long header form bit (0x80) and fixed bit (0x40) must be set.
    if (first & 0xc0) != 0xc0 {
        return Err(SniffError::NotMatched("not QUIC long header"));
    }

    let version = u32::from_be_bytes([packet[1], packet[2], packet[3], packet[4]]);
    let (salt, is_v2) = match version {
        QUIC_VERSION_1 => (&QUIC_V1_INITIAL_SALT, false),
        QUIC_VERSION_2 => (&QUIC_V2_INITIAL_SALT, true),
        _ => return Err(SniffError::NotMatched("unsupported QUIC version")),
    };

    // Long packet type bits: v1 Initial = 0b00, v2 Initial = 0b01.
    let pkt_type = (first & 0x30) >> 4;
    let expected_type = u8::from(is_v2);
    if pkt_type != expected_type {
        return Err(SniffError::NotMatched("not QUIC Initial packet"));
    }

    let mut pos = 5;
    let dcid_len = usize::from(
        *packet
            .get(pos)
            .ok_or(SniffError::NotMatched("short dcid"))?,
    );
    pos += 1;
    if pos + dcid_len > packet.len() {
        return Err(SniffError::NotMatched("truncated dcid"));
    }
    let dcid = &packet[pos..pos + dcid_len];
    pos += dcid_len;

    let scid_len = usize::from(
        *packet
            .get(pos)
            .ok_or(SniffError::NotMatched("short scid"))?,
    );
    pos += 1 + scid_len;
    if pos > packet.len() {
        return Err(SniffError::NotMatched("truncated scid"));
    }

    let (token_len, n) = read_quic_varint(&packet[pos..])?;
    pos += n;
    let token_len_usize =
        usize::try_from(token_len).map_err(|_| SniffError::NotMatched("token length overflow"))?;
    pos = pos
        .checked_add(token_len_usize)
        .ok_or(SniffError::NotMatched("token overflow"))?;
    if pos > packet.len() {
        return Err(SniffError::NotMatched("truncated token"));
    }

    let (payload_len, n) = read_quic_varint(&packet[pos..])?;
    pos += n;
    let pn_offset = pos;
    let payload_len_usize = usize::try_from(payload_len)
        .map_err(|_| SniffError::NotMatched("payload length overflow"))?;
    if pn_offset + payload_len_usize > packet.len() {
        return Err(SniffError::NotMatched("truncated QUIC payload"));
    }

    // Header protection sample starts 4 bytes after packet number offset (RFC 9001 §5.4.2).
    let sample_offset = pn_offset + 4;
    if sample_offset + 16 > packet.len() {
        return Err(SniffError::NotMatched("packet too short for HP sample"));
    }

    let (key, iv, hp_key) = derive_quic_initial_keys(dcid, salt, is_v2);

    // Unmask first byte and packet number with AES-128-ECB(hp_key, sample).
    let mut mask_block = [0u8; 16];
    mask_block.copy_from_slice(&packet[sample_offset..sample_offset + 16]);
    let hp_cipher = Aes128::new(&hp_key.into());
    hp_cipher.encrypt_block((&mut mask_block).into());

    let unprotected_first = first ^ (mask_block[0] & 0x0f);
    let pn_len = usize::from((unprotected_first & 0x03) + 1);
    if pn_len > payload_len_usize || payload_len_usize < pn_len + 16 {
        return Err(SniffError::NotMatched("invalid QUIC packet number length"));
    }

    let mut header = packet[..pn_offset + pn_len].to_vec();
    header[0] = unprotected_first;
    let mut pn: u32 = 0;
    for i in 0..pn_len {
        header[pn_offset + i] ^= mask_block[1 + i];
        pn = (pn << 8) | u32::from(header[pn_offset + i]);
    }

    // Construct 12-byte AEAD nonce = iv XOR big-endian packet number.
    let mut nonce_bytes = iv;
    let pn_be = (u64::from(pn)).to_be_bytes();
    for i in 0..8 {
        nonce_bytes[4 + i] ^= pn_be[i];
    }

    let ciphertext = &packet[pn_offset + pn_len..pn_offset + payload_len_usize];
    let aead = Aes128Gcm::new(&key.into());
    let plaintext = aead
        .decrypt(
            &nonce_bytes.into(),
            Payload {
                msg: ciphertext,
                aad: &header,
            },
        )
        .map_err(|_| SniffError::NotMatched("QUIC Initial AEAD decrypt failed"))?;

    // Extract CRYPTO frame(s) (frame type 0x06) at offset 0.
    let crypto_data = extract_quic_crypto_stream(&plaintext)?;
    sniff_client_hello(&crypto_data)
}

fn derive_quic_initial_keys(
    dcid: &[u8],
    salt: &[u8],
    is_v2: bool,
) -> ([u8; 16], [u8; 12], [u8; 16]) {
    let initial_hkdf = Hkdf::<Sha256>::new(Some(salt), dcid);
    let mut client_secret = [0u8; 32];
    hkdf_expand_label(&initial_hkdf, b"client in", &mut client_secret);

    let secret_hkdf = Hkdf::<Sha256>::from_prk(&client_secret).expect("32-byte SHA-256 PRK");
    let (key_lbl, iv_lbl, hp_lbl): (&[u8], &[u8], &[u8]) = if is_v2 {
        (b"quicv2 key", b"quicv2 iv", b"quicv2 hp")
    } else {
        (b"quic key", b"quic iv", b"quic hp")
    };

    let mut key = [0u8; 16];
    let mut iv = [0u8; 12];
    let mut hp = [0u8; 16];
    hkdf_expand_label(&secret_hkdf, key_lbl, &mut key);
    hkdf_expand_label(&secret_hkdf, iv_lbl, &mut iv);
    hkdf_expand_label(&secret_hkdf, hp_lbl, &mut hp);
    (key, iv, hp)
}

fn hkdf_expand_label(hkdf: &Hkdf<Sha256>, label: &[u8], out: &mut [u8]) {
    let full_label_len = 6 + label.len(); // "tls13 " + label
    let mut info = Vec::with_capacity(2 + 1 + full_label_len + 1);
    info.extend_from_slice(&(out.len() as u16).to_be_bytes());
    info.push(full_label_len as u8);
    info.extend_from_slice(b"tls13 ");
    info.extend_from_slice(label);
    info.push(0); // empty context
    let _ = hkdf.expand(&info, out);
}

fn extract_quic_crypto_stream(frames: &[u8]) -> Result<Vec<u8>, SniffError> {
    let mut pos = 0;
    let mut segments: Vec<(usize, &[u8])> = Vec::new();
    while pos < frames.len() {
        let frame_type = frames[pos];
        pos += 1;
        match frame_type {
            0x00 | 0x01 => {} // PADDING / PING
            0x06 => {
                // CRYPTO frame: offset (varint), length (varint), data
                let (offset, n1) = read_quic_varint(&frames[pos..])?;
                pos += n1;
                let (len, n2) = read_quic_varint(&frames[pos..])?;
                pos += n2;
                let off_usize = usize::try_from(offset)
                    .map_err(|_| SniffError::NotMatched("crypto offset overflow"))?;
                let len_usize = usize::try_from(len)
                    .map_err(|_| SniffError::NotMatched("crypto len overflow"))?;
                if pos + len_usize > frames.len() {
                    return Err(SniffError::NotMatched("truncated CRYPTO frame"));
                }
                segments.push((off_usize, &frames[pos..pos + len_usize]));
                pos += len_usize;
            }
            _ => break,
        }
    }
    if segments.is_empty() {
        return Err(SniffError::NotMatched("no CRYPTO frame in QUIC Initial"));
    }
    segments.sort_by_key(|&(off, _)| off);
    let mut out = Vec::new();
    for (off, data) in segments {
        if off <= out.len() {
            let skip = out.len() - off;
            if skip < data.len() {
                out.extend_from_slice(&data[skip..]);
            }
        }
    }
    Ok(out)
}

fn read_quic_varint(buf: &[u8]) -> Result<(u64, usize), SniffError> {
    let first = *buf.first().ok_or(SniffError::NotMatched("empty varint"))?;
    let prefix = first >> 6;
    let len = 1usize << prefix;
    if buf.len() < len {
        return Err(SniffError::NotMatched("truncated varint"));
    }
    let mut val = u64::from(first & 0x3f);
    for &b in &buf[1..len] {
        val = (val << 8) | u64::from(b);
    }
    Ok((val, len))
}

fn validate_domain_host(host: &str) -> Result<String, SniffError> {
    let unbracketed = host
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(host)
        .trim_end_matches('.');
    require_domain_name(unbracketed)?;
    Ok(unbracketed.to_ascii_lowercase())
}

fn require_domain_name(host: &str) -> Result<(), SniffError> {
    if host.parse::<IpAddr>().is_ok() {
        return Err(SniffError::HostIsIp);
    }
    let valid = host.len() <= 253
        && host
            .bytes()
            .any(|byte| byte.is_ascii_alphabetic() || matches!(byte, b'_' | b'-'))
        && host.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-'))
        });
    if valid {
        Ok(())
    } else {
        Err(SniffError::NotMatched("invalid domain name"))
    }
}

fn strip_port(host_port: &str) -> &str {
    if host_port.starts_with('[')
        && let Some(bracket_end) = host_port.find(']')
        && let Some(port) = host_port[bracket_end + 1..].strip_prefix(':')
        && !port.contains(['[', ']', ':'])
    {
        &host_port[..=bracket_end]
    } else if let Some((host, port)) = host_port.split_once(':')
        && !host.contains(['[', ']'])
        && !port.contains(['[', ']', ':'])
    {
        host
    } else {
        host_port
    }
}

fn find_crlf(data: &[u8]) -> Option<usize> {
    data.windows(2).position(|w| w == b"\r\n")
}

fn find_bytes(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack.windows(needle.len()).position(|w| w == needle)
}

#[cfg(test)]
mod tests {
    use super::{
        QUIC_V1_INITIAL_SALT, QUIC_V2_INITIAL_SALT, QUIC_VERSION_1, QUIC_VERSION_2, SniffError,
        SniffProtocol, derive_quic_initial_keys, sniff_http, sniff_quic, sniff_tcp, sniff_tls,
    };
    use aes::Aes128;
    use aes::cipher::{BlockCipherEncrypt, KeyInit};
    use aes_gcm::Aes128Gcm;
    use aes_gcm::aead::{Aead, Payload};

    fn build_client_hello(sni: &str) -> Vec<u8> {
        let sni_bytes = sni.as_bytes();
        let mut sni_ext = Vec::new();
        let list_len = (3 + sni_bytes.len()) as u16;
        sni_ext.extend_from_slice(&list_len.to_be_bytes());
        sni_ext.push(0x00); // host_name
        sni_ext.extend_from_slice(&(sni_bytes.len() as u16).to_be_bytes());
        sni_ext.extend_from_slice(sni_bytes);

        let mut extensions = Vec::new();
        extensions.extend_from_slice(&0x0000_u16.to_be_bytes()); // SNI type
        extensions.extend_from_slice(&(sni_ext.len() as u16).to_be_bytes());
        extensions.extend_from_slice(&sni_ext);

        let mut body = Vec::new();
        body.extend_from_slice(&[0x03, 0x03]); // TLS 1.2 legacy
        body.extend_from_slice(&[0x42; 32]); // random
        body.push(0); // session id len
        body.extend_from_slice(&2_u16.to_be_bytes()); // cipher suites len
        body.extend_from_slice(&[0x13, 0x01]); // TLS_AES_128_GCM_SHA256
        body.push(1); // compression methods len
        body.push(0); // null compression
        body.extend_from_slice(&(extensions.len() as u16).to_be_bytes());
        body.extend_from_slice(&extensions);

        let mut hs = Vec::new();
        hs.push(0x01); // ClientHello
        let len = body.len();
        hs.push(((len >> 16) & 0xff) as u8);
        hs.push(((len >> 8) & 0xff) as u8);
        hs.push((len & 0xff) as u8);
        hs.extend_from_slice(&body);
        hs
    }

    fn wrap_tls_record(handshake: &[u8]) -> Vec<u8> {
        let mut rec = vec![0x16, 0x03, 0x01];
        rec.extend_from_slice(&(handshake.len() as u16).to_be_bytes());
        rec.extend_from_slice(handshake);
        rec
    }

    fn build_quic_initial(version: u32, sni: &str) -> Vec<u8> {
        let is_v2 = version == QUIC_VERSION_2;
        let salt = if is_v2 {
            &QUIC_V2_INITIAL_SALT
        } else {
            &QUIC_V1_INITIAL_SALT
        };
        let dcid = [0x83, 0x94, 0xc8, 0xf0, 0x3e, 0x51, 0x57, 0x08];
        let (key, iv, hp_key) = derive_quic_initial_keys(&dcid, salt, is_v2);

        let ch = build_client_hello(sni);
        // CRYPTO frame: type=0x06, offset=0, len=ch.len() (2-byte varint), data
        let mut frames = vec![0x06, 0x00];
        let len_varint = 0x4000_u16 | (ch.len() as u16);
        frames.extend_from_slice(&len_varint.to_be_bytes());
        frames.extend_from_slice(&ch);
        // Pad so ciphertext >= 20 bytes for HP sample
        while frames.len() < 32 {
            frames.push(0x00);
        }

        let pn: u32 = 1;
        let pn_bytes = [pn as u8]; // 1-byte packet number (pn_len = 1 -> bits = 0)
        let first_byte: u8 = if is_v2 { 0xd0 } else { 0xc0 }; // long+fixed+type+pn_len=1
        let payload_len = pn_bytes.len() + frames.len() + 16;

        let mut header = Vec::new();
        header.push(first_byte);
        header.extend_from_slice(&version.to_be_bytes());
        header.push(dcid.len() as u8);
        header.extend_from_slice(&dcid);
        header.push(0); // scid len = 0
        header.push(0); // token len = 0
        let plen_varint = 0x4000_u16 | (payload_len as u16);
        header.extend_from_slice(&plen_varint.to_be_bytes());
        let pn_offset = header.len();
        header.extend_from_slice(&pn_bytes);

        let mut nonce_bytes = iv;
        let pn_be = u64::from(pn).to_be_bytes();
        for i in 0..8 {
            nonce_bytes[4 + i] ^= pn_be[i];
        }
        let aead = Aes128Gcm::new(&key.into());
        let ciphertext = aead
            .encrypt(
                &nonce_bytes.into(),
                Payload {
                    msg: &frames,
                    aad: &header,
                },
            )
            .unwrap();

        let mut pkt = header;
        pkt.extend_from_slice(&ciphertext);

        // Apply header protection
        let sample_offset = pn_offset + 4;
        let mut mask = [0u8; 16];
        mask.copy_from_slice(&pkt[sample_offset..sample_offset + 16]);
        let hp_cipher = Aes128::new(&hp_key.into());
        hp_cipher.encrypt_block((&mut mask).into());
        pkt[0] ^= mask[0] & 0x0f;
        pkt[pn_offset] ^= mask[1];
        pkt
    }

    #[test]
    fn sniffs_tls_http_and_quic_v1_v2_sni() {
        let ch = build_client_hello("WWW.Example.COM");
        let rec = wrap_tls_record(&ch);
        assert_eq!(sniff_tls(&rec).unwrap(), "WWW.Example.COM");
        let tcp_res = sniff_tcp(&rec).unwrap();
        assert_eq!(tcp_res.protocol, SniffProtocol::Tls);
        assert_eq!(tcp_res.domain, "WWW.Example.COM");

        // Partial TLS prefix requests more bytes
        assert!(matches!(
            sniff_tls(&rec[..10]),
            Err(SniffError::NeedMoreData(_))
        ));

        // HTTP/1.1 Host header + absolute URI + IP host rejection
        let http_req = b"GET /index.html HTTP/1.1\r\nHost: API.GitHub.com:8080\r\n\r\n";
        assert_eq!(sniff_http(http_req).unwrap(), "api.github.com");
        let http_ip = b"GET / HTTP/1.1\r\nHost: 1.1.1.1:80\r\n\r\n";
        assert_eq!(sniff_http(http_ip), Err(SniffError::HostIsIp));

        // QUIC v1 & v2 Initial packet decryption + SNI extraction
        let quic_v1 = build_quic_initial(QUIC_VERSION_1, "quic1.example.org");
        assert_eq!(sniff_quic(&quic_v1).unwrap(), "quic1.example.org");

        let quic_v2 = build_quic_initial(QUIC_VERSION_2, "quic2.example.org");
        assert_eq!(sniff_quic(&quic_v2).unwrap(), "quic2.example.org");
    }
}
