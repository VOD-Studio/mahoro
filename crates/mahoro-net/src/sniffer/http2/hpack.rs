use std::borrow::Cow;
use std::collections::VecDeque;

use httlib_huffman::{DecoderSpeed, decode};

use super::{SniffError, TCP_SNIFF_LIMIT};

const TABLE_LIMIT: usize = 4096;
const ENTRY_OVERHEAD: usize = 32;

// RFC 7541 Appendix A. Only :authority and host are used for routing, and both
// have empty static values. All names are needed for indexed literal entry sizes.
const STATIC_NAMES: &[&[u8]] = &[
    b":authority",
    b":method",
    b":method",
    b":path",
    b":path",
    b":scheme",
    b":scheme",
    b":status",
    b":status",
    b":status",
    b":status",
    b":status",
    b":status",
    b":status",
    b"accept-charset",
    b"accept-encoding",
    b"accept-language",
    b"accept-ranges",
    b"accept",
    b"access-control-allow-origin",
    b"age",
    b"allow",
    b"authorization",
    b"cache-control",
    b"content-disposition",
    b"content-encoding",
    b"content-language",
    b"content-length",
    b"content-location",
    b"content-range",
    b"content-type",
    b"cookie",
    b"date",
    b"etag",
    b"expect",
    b"expires",
    b"from",
    b"host",
    b"if-match",
    b"if-modified-since",
    b"if-none-match",
    b"if-range",
    b"if-unmodified-since",
    b"last-modified",
    b"link",
    b"location",
    b"max-forwards",
    b"proxy-authenticate",
    b"proxy-authorization",
    b"range",
    b"referer",
    b"refresh",
    b"retry-after",
    b"server",
    b"set-cookie",
    b"strict-transport-security",
    b"transfer-encoding",
    b"user-agent",
    b"vary",
    b"via",
    b"www-authenticate",
];

#[derive(Clone, Copy)]
enum NameKind {
    Authority,
    Host,
    Other,
}

#[derive(Clone, Copy)]
struct Name {
    kind: NameKind,
    len: usize,
}

impl Name {
    fn from_bytes(bytes: &[u8]) -> Self {
        let kind = match bytes {
            b":authority" => NameKind::Authority,
            b"host" => NameKind::Host,
            _ => NameKind::Other,
        };
        Self {
            kind,
            len: bytes.len(),
        }
    }
}

struct Entry {
    name: Name,
    value: Vec<u8>,
    size: usize,
}

pub(super) enum Progress {
    Host(Vec<u8>),
    Need(usize),
}

pub(super) struct Decoder {
    table: VecDeque<Entry>,
    table_size: usize,
    capacity: usize,
    pending: Vec<u8>,
}

impl Default for Decoder {
    fn default() -> Self {
        Self {
            table: VecDeque::new(),
            table_size: 0,
            capacity: TABLE_LIMIT,
            pending: Vec::new(),
        }
    }
}

impl Decoder {
    /// Feeds the available part of one HPACK fragment, retaining incomplete fields.
    pub(super) fn push(&mut self, bytes: &[u8]) -> Result<Progress, SniffError> {
        // Keep the byte buffer separate so field literals can borrow it while the table mutates.
        let mut pending = std::mem::take(&mut self.pending);
        pending.extend_from_slice(bytes);
        let mut consumed = 0;
        let mut hosts = Hosts::default();
        let progress = loop {
            let remaining = &pending[consumed..];
            if remaining.is_empty() {
                break Ok(Progress::Need(1));
            }
            match self.parse(remaining, &mut hosts) {
                Ok(length) => consumed += length,
                Err(FieldError::Need(length)) => {
                    break Ok(Progress::Need(length - remaining.len()));
                }
                Err(FieldError::Invalid) => {
                    break Err(SniffError::NotMatched("invalid HPACK field"));
                }
            }
        };
        if let Some(host) = hosts.authority.or(hosts.host) {
            return Ok(Progress::Host(host));
        }
        pending.drain(..consumed);
        self.pending = pending;
        progress
    }

    fn parse(&mut self, bytes: &[u8], hosts: &mut Hosts) -> Result<usize, FieldError> {
        let mut input = FieldInput { bytes, pos: 0 };
        let first = input.peek()?;
        if first & 0x80 != 0 {
            let (name, value) = self.get(input.integer(7)?)?;
            hosts.record(name, value);
        } else if first & 0xe0 == 0x20 {
            let capacity = input.integer(5)?;
            // The reference accepts a size update while the first block's table is empty.
            if self.table_size != 0 || capacity > TABLE_LIMIT {
                return Err(FieldError::Invalid);
            }
            self.capacity = capacity;
            self.evict();
        } else {
            let incremental = first & 0x40 != 0;
            let index = input.integer(if incremental { 6 } else { 4 })?;
            let name = if index == 0 {
                Name::from_bytes(&input.string()?)
            } else {
                self.get(index)?.0
            };
            let value = input.string()?;
            hosts.record(name, &value);
            if incremental {
                let size = name.len + value.len() + ENTRY_OVERHEAD;
                let value = if matches!(name.kind, NameKind::Other) {
                    Vec::new()
                } else {
                    value.into_owned()
                };
                self.table.push_front(Entry { name, value, size });
                self.table_size += size;
                self.evict();
            }
        }
        Ok(input.pos)
    }

    fn get(&self, index: usize) -> Result<(Name, &[u8]), FieldError> {
        let offset = index.checked_sub(1).ok_or(FieldError::Invalid)?;
        if let Some(name) = STATIC_NAMES.get(offset) {
            Ok((Name::from_bytes(name), &[]))
        } else {
            self.table
                .get(offset - STATIC_NAMES.len())
                .map(|entry| (entry.name, entry.value.as_slice()))
                .ok_or(FieldError::Invalid)
        }
    }

    fn evict(&mut self) {
        while self.table_size > self.capacity {
            let Some(entry) = self.table.pop_back() else {
                break;
            };
            self.table_size -= entry.size;
        }
    }
}

#[derive(Default)]
struct Hosts {
    authority: Option<Vec<u8>>,
    host: Option<Vec<u8>>,
}

impl Hosts {
    fn record(&mut self, name: Name, value: &[u8]) {
        let target = match name.kind {
            NameKind::Authority => &mut self.authority,
            NameKind::Host => &mut self.host,
            NameKind::Other => return,
        };
        *target = (!value.is_empty()).then(|| value.to_vec());
    }
}

enum FieldError {
    Invalid,
    Need(usize),
}

struct FieldInput<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> FieldInput<'a> {
    fn peek(&self) -> Result<u8, FieldError> {
        self.bytes
            .get(self.pos)
            .copied()
            .ok_or(FieldError::Need(self.pos + 1))
    }

    fn integer(&mut self, prefix: u8) -> Result<usize, FieldError> {
        let mask = (1 << prefix) - 1;
        let mut value = u64::from(self.peek()? & mask);
        self.pos += 1;
        if value < u64::from(mask) {
            return Ok(value as usize);
        }
        for shift in (0..64).step_by(7) {
            let byte = self.peek()?;
            self.pos += 1;
            let digit = u64::from(byte & 0x7f)
                .checked_mul(1 << shift)
                .ok_or(FieldError::Invalid)?;
            value = value.checked_add(digit).ok_or(FieldError::Invalid)?;
            if byte & 0x80 == 0 {
                return usize::try_from(value).map_err(|_| FieldError::Invalid);
            }
        }
        Err(FieldError::Invalid)
    }

    fn string(&mut self) -> Result<Cow<'a, [u8]>, FieldError> {
        let huffman = self.peek()? & 0x80 != 0;
        let length = self.integer(7)?;
        let end = self
            .pos
            .checked_add(length)
            .filter(|&size| size <= TCP_SNIFF_LIMIT)
            .ok_or(FieldError::Invalid)?;
        let bytes = self.bytes.get(self.pos..end).ok_or(FieldError::Need(end))?;
        self.pos = end;
        if huffman {
            let mut output = Vec::new();
            decode(bytes, &mut output, DecoderSpeed::FiveBits).map_err(|_| FieldError::Invalid)?;
            Ok(Cow::Owned(output))
        } else {
            Ok(Cow::Borrowed(bytes))
        }
    }
}
