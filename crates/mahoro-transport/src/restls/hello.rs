use bytes::{Buf, BytesMut};

use super::{HANDSHAKE, HEADER_LEN};

pub(super) const RETRY_RANDOM: [u8; 32] = [
    0xcf, 0x21, 0xad, 0x74, 0xe5, 0x9a, 0x61, 0x11, 0xbe, 0x1d, 0x8c, 0x02, 0x1e, 0x65, 0xb8, 0x91,
    0xc2, 0xa2, 0x11, 0x16, 0x7a, 0xbb, 0x8c, 0x5e, 0x07, 0x9e, 0x09, 0xe2, 0xc8, 0xa8, 0x33, 0x9c,
];
const MAX_HANDSHAKE: usize = 65_536;

fn message_len(header: &[u8; 4]) -> usize {
    u32::from_be_bytes([0, header[1], header[2], header[3]]) as usize
}

fn handshake(record: &[u8], expected: u8) -> Option<&[u8]> {
    if record.first() != Some(&HANDSHAKE) {
        return None;
    }
    let (header, body) = record.get(HEADER_LEN..)?.split_first_chunk::<4>()?;
    (header[0] == expected).then_some(())?;
    body.get(..message_len(header))
}

fn take<'a>(bytes: &mut &'a [u8], size: usize) -> Option<&'a [u8]> {
    let (front, remaining) = bytes.split_at_checked(size)?;
    *bytes = remaining;
    Some(front)
}

fn vector<'a>(bytes: &mut &'a [u8], length_size: usize) -> Option<&'a [u8]> {
    let size = take(bytes, length_size)?
        .iter()
        .fold(0, |size, byte| (size << 8) | usize::from(*byte));
    take(bytes, size)
}

fn extensions<'a>(body: &'a [u8], mut read: impl FnMut(u16, &'a [u8]) -> Option<()>) -> Option<()> {
    if body.is_empty() {
        return Some(());
    }
    let mut encoded = body;
    let mut items = vector(&mut encoded, 2)?;
    if !encoded.is_empty() {
        return None;
    }
    while !items.is_empty() {
        let code = u16::from_be_bytes(take(&mut items, 2)?.try_into().ok()?);
        read(code, vector(&mut items, 2)?)?;
    }
    Some(())
}

pub(super) struct ClientHello<'a> {
    pub(super) id: &'a [u8],
    pub(super) ticket: &'a [u8],
    shares: &'a [u8],
    identities: &'a [u8],
}

impl<'a> ClientHello<'a> {
    pub(super) fn parse(record: &'a [u8]) -> Option<Self> {
        Self::parse_body(handshake(record, 1)?)
    }

    pub(super) fn parse_body(body: &'a [u8]) -> Option<Self> {
        let mut body = body.get(34..)?;
        let id = vector(&mut body, 1)?;
        vector(&mut body, 2)?; // Cipher suites.
        vector(&mut body, 1)?; // Compression methods.
        let mut hello = Self {
            id,
            ticket: &[],
            shares: &[],
            identities: &[],
        };
        extensions(body, |code, mut value| {
            match code {
                35 => hello.ticket = value,
                41 => hello.identities = vector(&mut value, 2)?,
                51 => hello.shares = vector(&mut value, 2)?,
                _ => {}
            }
            Some(())
        })?;
        Some(hello)
    }

    pub(super) fn client_auth(&self, secret: &[u8; 32]) -> Option<blake3::Hash> {
        let mut hash = blake3::Hasher::new_keyed(secret);
        let mut shares = self.shares;
        while !shares.is_empty() {
            hash.update(take(&mut shares, 2)?);
            hash.update(vector(&mut shares, 2)?);
        }
        let mut identities = self.identities;
        while !identities.is_empty() {
            hash.update(vector(&mut identities, 2)?);
            take(&mut identities, 4)?; // Obfuscated ticket age.
        }
        Some(hash.finalize())
    }
}

pub(super) struct ServerHello {
    pub(super) random: [u8; 32],
    pub(super) tls13: bool,
    pub(super) tls12_gcm: bool,
    pub(super) resumed: bool,
}

impl ServerHello {
    pub(super) fn parse(record: &[u8]) -> Option<Self> {
        let mut body = handshake(record, 2)?.get(2..)?;
        let random = take(&mut body, 32)?.try_into().ok()?;
        vector(&mut body, 1)?; // Session ID.
        let cipher = u16::from_be_bytes(take(&mut body, 2)?.try_into().ok()?);
        take(&mut body, 1)?; // Compression method.
        let mut hello = Self {
            random,
            tls13: false,
            tls12_gcm: matches!(cipher, 0xc02f | 0xc02b | 0xc030 | 0xc02c),
            resumed: false,
        };
        extensions(body, |code, value| {
            match code {
                41 => hello.resumed = true,
                43 => hello.tls13 = value == [3, 4],
                _ => {}
            }
            Some(())
        })?;
        Some(hello)
    }
}

#[derive(Default)]
pub(super) struct Messages(BytesMut);

impl Messages {
    pub(super) fn inspect(
        &mut self,
        record: &[u8],
        mut message: impl FnMut(u8, &[u8]) -> bool,
    ) -> std::io::Result<()> {
        self.0.extend_from_slice(&record[HEADER_LEN..]);
        while let Some((header, tail)) = self.0.split_first_chunk::<4>() {
            let length = message_len(header);
            if length > MAX_HANDSHAKE {
                return Err(super::invalid(
                    "restls: TLS handshake message exceeds maximum",
                ));
            }
            let Some(body) = tail.get(..length) else {
                return Ok(());
            };
            let more = message(header[0], body);
            self.0.advance(4 + length);
            if !more {
                break;
            }
        }
        Ok(())
    }
}
