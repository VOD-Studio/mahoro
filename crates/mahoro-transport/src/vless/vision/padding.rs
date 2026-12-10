//! Vision padding framing and buffer reshaping (`xtls-rprx-vision`).
//!
//! Ported from `reference/mihomo/transport/vless/vision/padding.go`.

use rand::RngExt as _;

use super::filter::{TLS_APPLICATION_DATA_START, rfind_subslice};

pub(super) const PADDING_HEADER_LEN: usize = 16 + 1 + 2 + 2; // 21
pub(super) const SHORT_PADDING_HEADER_LEN: usize = 1 + 2 + 2; // 5
pub(super) const XRAY_BUF_SIZE: usize = 8192;
pub(super) const BUFFER_LIMIT: usize = XRAY_BUF_SIZE - PADDING_HEADER_LEN; // 8171

pub(super) const COMMAND_PADDING_CONTINUE: u8 = 0x00;
pub(super) const COMMAND_PADDING_END: u8 = 0x01;
pub(super) const COMMAND_PADDING_DIRECT: u8 = 0x02;

/// Appends a Vision-padded block (`[uuid?] [cmd] [content_len] [padding_len] [content] [pad]`)
/// into `out`, consuming `user_uuid` if present.
pub(super) fn append_padded(
    out: &mut Vec<u8>,
    content: &[u8],
    command: u8,
    user_uuid: &mut Option<[u8; 16]>,
    padding_tls: bool,
) {
    let content_len = content.len() as u16;
    let padding_len: u16 = if content_len < 900 {
        let mut rng = rand::rng();
        if padding_tls {
            rng.random_range(0u16..500) + 900 - content_len
        } else {
            rng.random_range(0u16..256)
        }
    } else {
        0
    };

    let header_len = if user_uuid.is_some() {
        PADDING_HEADER_LEN
    } else {
        SHORT_PADDING_HEADER_LEN
    };
    out.reserve(header_len + content.len() + usize::from(padding_len));

    if let Some(uuid) = user_uuid.take() {
        out.extend_from_slice(&uuid);
    }
    out.push(command);
    out.extend_from_slice(&content_len.to_be_bytes());
    out.extend_from_slice(&padding_len.to_be_bytes());
    out.extend_from_slice(content);
    out.resize(out.len() + usize::from(padding_len), 0);
}

/// Splits `data` into slices strictly smaller than `BUFFER_LIMIT` (8171 bytes),
/// preferring to cut right before the last TLS Application Data header `[0x17, 0x03, 0x03]`
/// when it falls in `[21, 8171]`.
pub(super) fn reshape_buffer(mut data: &[u8]) -> Vec<&[u8]> {
    if data.len() < BUFFER_LIMIT {
        return vec![data];
    }
    let mut chunks = Vec::new();
    while data.len() >= BUFFER_LIMIT {
        let cut_at = match rfind_subslice(data, &TLS_APPLICATION_DATA_START) {
            Some(pos) if (PADDING_HEADER_LEN..=BUFFER_LIMIT).contains(&pos) => pos,
            _ => XRAY_BUF_SIZE / 2,
        };
        let (head, tail) = data.split_at(cut_at);
        chunks.push(head);
        data = tail;
    }
    chunks.push(data);
    chunks
}
