//! Recognizes the first request's authority on a cleartext HTTP/2 connection.

mod hpack;

use super::{SniffError, TCP_SNIFF_LIMIT, strip_port, validate_domain_host};

pub(super) const PREFACE: &[u8] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";
const FRAME_HEADER: usize = 9;
const DEFAULT_MAX_FRAME: usize = 1 << 14;

const HEADERS: u8 = 1;
const SETTINGS: u8 = 4;
const CONTINUATION: u8 = 9;

const ACK: u8 = 0x01;
const END_HEADERS: u8 = 0x04;
const PADDED: u8 = 0x08;
const PRIORITY: u8 = 0x20;

const INVALID: SniffError = SniffError::NotMatched("invalid HTTP/2 frame sequence");
const NO_HOST: SniffError = SniffError::NotMatched("no HTTP/2 authority or host header");

pub(super) struct Probe {
    next_frame: usize,
    header_stream: Option<u32>,
    fragment: Option<Fragment>,
    decoder: hpack::Decoder,
}

struct Fragment {
    consumed: usize,
    end: usize,
    end_headers: bool,
}

impl Default for Probe {
    fn default() -> Self {
        Self {
            next_frame: PREFACE.len(),
            header_stream: None,
            fragment: None,
            decoder: hpack::Decoder::default(),
        }
    }
}

impl Probe {
    pub(super) fn sniff(&mut self, prefix: &[u8]) -> Result<String, SniffError> {
        let data = &prefix[..prefix.len().min(TCP_SNIFF_LIMIT)];
        loop {
            if let Some(fragment) = &mut self.fragment {
                let available = data.len().min(fragment.end);
                let mut need = 1;
                if available > fragment.consumed {
                    let chunk = &data[fragment.consumed..available];
                    match self.decoder.push(chunk)? {
                        hpack::Progress::Host(host) => {
                            let value = std::str::from_utf8(&host).map_err(|_| NO_HOST)?;
                            return validate_domain_host(strip_port(value));
                        }
                        hpack::Progress::Need(additional) => need = additional,
                    }
                    fragment.consumed = available;
                }
                if fragment.end_headers && fragment.consumed == fragment.end {
                    return Err(NO_HOST);
                }
                if available < fragment.end {
                    let next = (fragment.consumed + need).min(fragment.end);
                    return Err(SniffError::NeedMoreData(next));
                }
                self.fragment = None;
            }

            let start = self.next_frame + FRAME_HEADER;
            let header = data
                .get(self.next_frame..start)
                .ok_or(SniffError::NeedMoreData(start))?;
            let length = (usize::from(header[0]) << 16)
                | (usize::from(header[1]) << 8)
                | usize::from(header[2]);
            let (kind, flags) = (header[3], header[4]);
            let stream =
                u32::from_be_bytes([header[5], header[6], header[7], header[8]]) & 0x7fff_ffff;
            let end = start + length;

            if self.next_frame == PREFACE.len() && (kind != SETTINGS || flags & ACK != 0) {
                return Err(INVALID);
            }
            // The configured default applies before this client can receive server settings.
            if length > DEFAULT_MAX_FRAME {
                return Err(INVALID);
            }
            if kind == SETTINGS
                && (stream != 0 || (flags & ACK != 0 && length != 0) || !length.is_multiple_of(6))
            {
                return Err(INVALID);
            }

            match self.header_stream {
                Some(expected) if kind != CONTINUATION || stream != expected => {
                    return Err(INVALID);
                }
                None if kind == CONTINUATION || (kind == HEADERS && stream == 0) => {
                    return Err(INVALID);
                }
                _ => {}
            }
            if kind != HEADERS && kind != CONTINUATION {
                if data.len() < end {
                    return Err(SniffError::NeedMoreData(end));
                }
                self.next_frame = end;
                continue;
            }

            let (fragment_start, fragment_end) = if kind == HEADERS {
                fragment_bounds(data, start, end, flags)?
            } else {
                (start, end)
            };
            self.header_stream = Some(stream);
            self.fragment = Some(Fragment {
                consumed: fragment_start,
                end: fragment_end,
                end_headers: flags & END_HEADERS != 0,
            });
            self.next_frame = end;
        }
    }
}

fn fragment_bounds(
    data: &[u8],
    mut start: usize,
    mut end: usize,
    flags: u8,
) -> Result<(usize, usize), SniffError> {
    if flags & PADDED != 0 {
        if start == end {
            return Err(INVALID);
        }
        let padding = data
            .get(start)
            .copied()
            .ok_or(SniffError::NeedMoreData(start + 1))?;
        let padding = usize::from(padding);
        if padding >= end - start {
            return Err(INVALID);
        }
        start += 1;
        end -= padding;
    }
    if flags & PRIORITY != 0 {
        if end - start < 5 {
            return Err(INVALID);
        }
        start += 5;
    }
    Ok((start, end))
}
