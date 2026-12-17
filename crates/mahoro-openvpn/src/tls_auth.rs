//! OpenVPN tls-auth control packets with the configured HMAC digest.

use std::io;

use hmac::{Hmac, KeyInit, Mac};
use md5::Md5;
use sha1::Sha1;
use sha2::{Sha256, Sha384, Sha512};
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

use crate::tls_crypt::{HEADER_LEN, OpenedControl, STATIC_KEY_LEN};
use crate::{ControlPacket, invalid};

const HMAC_SLOT_LEN: usize = 64;

#[derive(Clone, Copy)]
pub(crate) enum Digest {
    Md5,
    Sha1,
    Sha256,
    Sha384,
    Sha512,
}

impl Digest {
    pub(crate) fn parse(name: &str) -> io::Result<Self> {
        match name.trim().to_ascii_uppercase().as_str() {
            "MD5" => Ok(Self::Md5),
            "SHA1" | "SHA-1" => Ok(Self::Sha1),
            "" | "SHA256" => Ok(Self::Sha256),
            "SHA384" => Ok(Self::Sha384),
            "SHA512" => Ok(Self::Sha512),
            _ => Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "unsupported OpenVPN tls-auth digest",
            )),
        }
    }

    pub(crate) fn size(&self) -> usize {
        match self {
            Self::Md5 => 16,
            Self::Sha1 => 20,
            Self::Sha256 => 32,
            Self::Sha384 => 48,
            Self::Sha512 => 64,
        }
    }

    pub(crate) fn name(&self) -> &'static str {
        match self {
            Self::Md5 => "MD5",
            Self::Sha1 => "SHA1",
            Self::Sha256 => "SHA256",
            Self::Sha384 => "SHA384",
            Self::Sha512 => "SHA512",
        }
    }

    pub(crate) fn sign(&self, key: &[u8], parts: &[&[u8]], output: &mut [u8]) {
        match self {
            Self::Md5 => sign::<Hmac<Md5>>(key, parts, output),
            Self::Sha1 => sign::<Hmac<Sha1>>(key, parts, output),
            Self::Sha256 => sign::<Hmac<Sha256>>(key, parts, output),
            Self::Sha384 => sign::<Hmac<Sha384>>(key, parts, output),
            Self::Sha512 => sign::<Hmac<Sha512>>(key, parts, output),
        }
    }
}

fn sign<M: KeyInit + Mac>(key: &[u8], parts: &[&[u8]], output: &mut [u8]) {
    let mut mac = <M as KeyInit>::new_from_slice(key).expect("HMAC supports variable-length keys");
    for part in parts {
        mac.update(part);
    }
    output.copy_from_slice(&mac.finalize().into_bytes());
}

#[derive(Clone)]
pub struct TlsAuth {
    digest: Digest,
    send: Zeroizing<[u8; HMAC_SLOT_LEN]>,
    receive: Zeroizing<[u8; HMAC_SLOT_LEN]>,
}

impl TlsAuth {
    pub fn new(
        static_key: &[u8; STATIC_KEY_LEN],
        key_direction: &str,
        auth: &str,
    ) -> io::Result<Self> {
        let (key0, key1) = (&static_key[64..128], &static_key[192..256]);
        let (send, receive) = match key_direction {
            "" => (key0, key0),
            "0" => (key0, key1),
            "1" => (key1, key0),
            _ => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "invalid OpenVPN tls-auth key direction",
                ));
            }
        };
        let digest = Digest::parse(auth)?;
        let size = digest.size();
        let mut keys = Self {
            digest,
            send: Zeroizing::new([0; HMAC_SLOT_LEN]),
            receive: Zeroizing::new([0; HMAC_SLOT_LEN]),
        };
        keys.send[..size].copy_from_slice(&send[..size]);
        keys.receive[..size].copy_from_slice(&receive[..size]);
        Ok(keys)
    }

    pub fn tag_size(&self) -> usize {
        self.digest.size()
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
        let tag_size = self.tag_size();
        let id_start = HEADER_LEN + tag_size;
        let body_start = id_start + 8;
        output.resize(plain_length + tag_size + 8, 0);
        output.copy_within(HEADER_LEN..plain_length, body_start);
        output[id_start..id_start + 4].copy_from_slice(&packet_id.to_be_bytes());
        output[id_start + 4..body_start].copy_from_slice(&unix_time.to_be_bytes());
        let (header, tail) = output.split_at_mut(HEADER_LEN);
        let (tag, tail) = tail.split_at_mut(tag_size);
        let (ids, body) = tail.split_at(8);
        self.digest
            .sign(&self.send[..tag_size], &[ids, header, body], tag);
        Ok(output)
    }

    /// Authenticates the control frame and packet ID. The session tracks replay state.
    pub fn unprotect(&self, input: &[u8]) -> io::Result<OpenedControl> {
        let tag_size = self.tag_size();
        let (header, rest) = input
            .split_first_chunk::<HEADER_LEN>()
            .ok_or_else(|| invalid("tls-auth packet too short"))?;
        let (tag, rest) = rest
            .split_at_checked(tag_size)
            .ok_or_else(|| invalid("tls-auth packet too short"))?;
        let (ids, body) = rest
            .split_first_chunk::<8>()
            .filter(|(_, body)| !body.is_empty())
            .ok_or_else(|| invalid("tls-auth packet too short"))?;
        let mut expected = [0; HMAC_SLOT_LEN];
        self.digest.sign(
            &self.receive[..tag_size],
            &[ids, header, body],
            &mut expected[..tag_size],
        );
        if !bool::from(tag.ct_eq(&expected[..tag_size])) {
            return Err(invalid("tls-auth authentication failed"));
        }
        let mut plain = Zeroizing::new(Vec::with_capacity(HEADER_LEN + body.len()));
        plain.extend_from_slice(header);
        plain.extend_from_slice(body);
        Ok(OpenedControl::new(ids, plain))
    }
}
