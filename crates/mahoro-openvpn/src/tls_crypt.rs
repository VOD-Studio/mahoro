//! OpenVPN tls-crypt control packet protection.

use std::io;

use aes::Aes256;
use aes::cipher::{KeyIvInit, StreamCipher};
use ctr::Ctr128BE;
use hmac::{Hmac, KeyInit, Mac};
use sha2::Sha256;
use zeroize::Zeroizing;

use crate::{ControlPacket, invalid};

pub(crate) const HEADER_LEN: usize = 9;
pub(crate) const STATIC_KEY_LEN: usize = 256;
const AUTHENTICATED_HEADER_LEN: usize = HEADER_LEN + 8;
const TAG_LEN: usize = 32;
const OVERHEAD: usize = AUTHENTICATED_HEADER_LEN + TAG_LEN - HEADER_LEN;

type Aes256Ctr = Ctr128BE<Aes256>;
type PacketMac = Hmac<Sha256>;

/// Reads OpenVPN static key material in hexadecimal or a Static key block.
pub fn decode_static_key(input: &str) -> io::Result<Zeroizing<[u8; STATIC_KEY_LEN]>> {
    let mut encoded = Zeroizing::new([0; STATIC_KEY_LEN * 2]);
    let mut length = 0usize;
    for line in input.lines().map(str::trim) {
        if line.is_empty()
            || line.starts_with('#')
            || line.starts_with("-----BEGIN OpenVPN Static key")
            || line.starts_with("-----END OpenVPN Static key")
        {
            continue;
        }
        let end = length
            .checked_add(line.len())
            .filter(|&end| end <= encoded.len())
            .ok_or_else(|| invalid("invalid OpenVPN static key length"))?;
        encoded[length..end].copy_from_slice(line.as_bytes());
        length = end;
    }
    if length != encoded.len() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!(
                "invalid static key length {}, expected {STATIC_KEY_LEN} bytes",
                length / 2
            ),
        ));
    }
    let mut key = Zeroizing::new([0; STATIC_KEY_LEN]);
    hex::decode_to_slice(encoded.as_slice(), key.as_mut_slice())
        .map_err(|_| invalid("invalid OpenVPN static key hex"))?;
    Ok(key)
}

#[derive(Clone, Copy)]
pub enum Role {
    Client,
    Server,
}

#[derive(Clone)]
struct DirectionKeys {
    cipher: Zeroizing<[u8; 32]>,
    mac: Zeroizing<[u8; 32]>,
}

impl DirectionKeys {
    fn new(slot: &[u8; 128]) -> Self {
        let mut keys = Self {
            cipher: Zeroizing::default(),
            mac: Zeroizing::default(),
        };
        keys.cipher.copy_from_slice(&slot[..32]);
        keys.mac.copy_from_slice(&slot[64..96]);
        keys
    }

    fn mac(&self, header: &[u8], body: &[u8]) -> PacketMac {
        let mut mac = PacketMac::new_from_slice(self.mac.as_ref()).expect("fixed-size MAC key");
        mac.update(header);
        mac.update(body);
        mac
    }

    fn apply_cipher(&self, tag: &[u8; TAG_LEN], body: &mut [u8]) -> io::Result<()> {
        let iv = tag
            .first_chunk::<16>()
            .expect("tag contains the AES counter");
        Aes256Ctr::new((&*self.cipher).into(), iv.into())
            .try_apply_keystream(body)
            .map_err(|_| invalid("tls-crypt AES counter exhausted"))
    }
}

#[derive(Clone)]
pub struct TlsCrypt {
    send: DirectionKeys,
    receive: DirectionKeys,
}

impl TlsCrypt {
    pub fn new(static_key: &[u8; STATIC_KEY_LEN], role: Role) -> Self {
        let (slot0, slot1) = static_key.split_at(STATIC_KEY_LEN / 2);
        let (send, receive) = match role {
            Role::Client => (slot1, slot0),
            Role::Server => (slot0, slot1),
        };
        Self {
            send: DirectionKeys::new(send.try_into().expect("128-byte send slot")),
            receive: DirectionKeys::new(receive.try_into().expect("128-byte receive slot")),
        }
    }

    pub fn protect(
        &self,
        packet: &ControlPacket<'_>,
        packet_id: u32,
        unix_time: u32,
    ) -> io::Result<Vec<u8>> {
        let mut output = Vec::new();
        packet.append(&mut output)?;
        let plain_length = output.len();
        output.resize(plain_length + OVERHEAD, 0);
        output.copy_within(HEADER_LEN..plain_length, AUTHENTICATED_HEADER_LEN + TAG_LEN);
        output[HEADER_LEN..HEADER_LEN + 4].copy_from_slice(&packet_id.to_be_bytes());
        output[HEADER_LEN + 4..AUTHENTICATED_HEADER_LEN].copy_from_slice(&unix_time.to_be_bytes());
        let (header, tail) = output.split_at_mut(AUTHENTICATED_HEADER_LEN);
        let (tag_bytes, body) = tail.split_at_mut(TAG_LEN);
        let tag = self.send.mac(header, body).finalize().into_bytes().into();
        self.send.apply_cipher(&tag, body)?;
        tag_bytes.copy_from_slice(&tag);
        Ok(output)
    }

    /// Verifies the packet before returning the control bytes and authenticated packet ID.
    /// The control session is responsible for tracking which packet IDs it has received.
    pub fn unprotect(&self, input: &[u8]) -> io::Result<OpenedControl> {
        let (header, rest) = input
            .split_first_chunk::<AUTHENTICATED_HEADER_LEN>()
            .ok_or_else(|| invalid("tls-crypt packet too short"))?;
        let (tag, encrypted_body) = rest
            .split_first_chunk::<TAG_LEN>()
            .ok_or_else(|| invalid("tls-crypt packet too short"))?;
        let mut plain = Zeroizing::new(Vec::with_capacity(HEADER_LEN + encrypted_body.len()));
        plain.extend_from_slice(&header[..HEADER_LEN]);
        plain.extend_from_slice(encrypted_body);
        let body = &mut plain[HEADER_LEN..];
        self.receive.apply_cipher(tag, body)?;
        self.receive
            .mac(header, body)
            .verify_slice(tag)
            .map_err(|_| invalid("tls-crypt authentication failed"))?;
        let ids = header.last_chunk::<8>().expect("packet ID and timestamp");
        Ok(OpenedControl::new(ids, plain))
    }
}

pub struct OpenedControl {
    pub packet_id: u32,
    pub unix_time: u32,
    plain: Zeroizing<Vec<u8>>,
}

impl OpenedControl {
    pub(crate) fn new(ids: &[u8; 8], plain: Zeroizing<Vec<u8>>) -> Self {
        let (packet_id, unix_time) = ids.split_at(4);
        Self {
            packet_id: u32::from_be_bytes(packet_id.try_into().expect("4-byte packet ID")),
            unix_time: u32::from_be_bytes(unix_time.try_into().expect("4-byte timestamp")),
            plain,
        }
    }

    pub fn packet(&self) -> io::Result<ControlPacket<'_>> {
        ControlPacket::decode(&self.plain)
    }
}
