// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! VL1 packet encoding with clear HELLO, Salsa20/12, AES and protocol-13 HELLO support.

use aes::Aes256;
use ctr::Ctr128BE;
use poly1305::Poly1305;
use salsa20::{
    Salsa12,
    cipher::{KeyInit, KeyIvInit, StreamCipher},
};
use std::sync::OnceLock;
use subtle::ConstantTimeEq;
use x25519_dalek::{X25519_BASEPOINT_BYTES, x25519};
use zeroize::Zeroizing;

use crate::{Identity, Result, address::from_bytes, address_bytes, gmac_siv, identity::derive_key};

pub const MIN_PHYSICAL_MTU: usize = 510;
pub const DEFAULT_PHYSICAL_MTU: usize = 1432;
pub const MAX_PHYSICAL_MTU: usize = 10324;
pub const MIN_SIZE: usize = 28;
pub const MAX_SIZE: usize = 7 * DEFAULT_PHYSICAL_MTU;
pub const FRAGMENT_HEADER: usize = 16;
pub const INVALID: &str = "invalid ZeroTier packet";

pub mod verb {
    pub const NOP: u8 = 0;
    pub const HELLO: u8 = 1;
    pub const ERROR: u8 = 2;
    pub const OK: u8 = 3;
    pub const WHOIS: u8 = 4;
    pub const RENDEZVOUS: u8 = 5;
    pub const FRAME: u8 = 6;
    pub const EXT_FRAME: u8 = 7;
    pub const ECHO: u8 = 8;
    pub const MULTICAST_LIKE: u8 = 9;
    pub const NETWORK_CREDENTIALS: u8 = 10;
    pub const NETWORK_CONFIG_REQUEST: u8 = 11;
    pub const NETWORK_CONFIG: u8 = 12;
    pub const MULTICAST_GATHER: u8 = 13;
    pub const MULTICAST_FRAME: u8 = 14;
    pub const PUSH_DIRECT_PATHS: u8 = 16;
    pub const ACK: u8 = 18;
    pub const QOS_MEASUREMENT: u8 = 19;
    pub const USER_MESSAGE: u8 = 20;
    pub const REMOTE_TRACE: u8 = 21;
    pub const PATH_NEGOTIATION: u8 = 22;
}

pub struct Keys {
    master: Zeroizing<[u8; 48]>,
    aes: OnceLock<gmac_siv::Keys>,
}

impl Keys {
    pub fn new(master: Zeroizing<[u8; 48]>) -> Self {
        Self {
            master,
            aes: OnceLock::new(),
        }
    }
    fn aes(&self) -> &gmac_siv::Keys {
        self.aes.get_or_init(|| gmac_siv::Keys::new(&self.master))
    }
}

pub enum Protection<'a> {
    Authenticated,
    Salsa,
    Aes,
    Extended(&'a Identity),
}

#[derive(Clone)]
pub struct Packet {
    data: Vec<u8>,
}

impl Packet {
    pub fn new(destination: u64, source: u64, verb: u8, payload: &[u8]) -> Result<Self> {
        if payload.len() > MAX_SIZE - MIN_SIZE {
            return Err(INVALID.to_owned());
        }
        let mut data = Vec::with_capacity(MIN_SIZE + payload.len());
        data.resize(MIN_SIZE, 0);
        getrandom::fill(&mut data[..8]).map_err(|error| error.to_string())?;
        data[8..13].copy_from_slice(&address_bytes(destination));
        data[13..18].copy_from_slice(&address_bytes(source));
        data[27] = verb;
        data.extend_from_slice(payload);
        Ok(Self { data })
    }
    pub fn parse(data: Vec<u8>) -> Result<Self> {
        if !(MIN_SIZE..=MAX_SIZE).contains(&data.len()) {
            return Err(INVALID.to_owned());
        }
        Ok(Self { data })
    }
    pub fn bytes(&self) -> &[u8] {
        &self.data
    }
    pub fn into_bytes(self) -> Vec<u8> {
        self.data
    }
    pub fn id(&self) -> u64 {
        u64::from_be_bytes(self.data[..8].try_into().unwrap())
    }
    pub fn set_id(&mut self, id: u64) {
        self.data[..8].copy_from_slice(&id.to_be_bytes());
    }
    pub fn destination(&self) -> u64 {
        from_bytes(self.data[8..13].try_into().unwrap())
    }
    pub fn source(&self) -> u64 {
        from_bytes(self.data[13..18].try_into().unwrap())
    }
    pub fn verb(&self) -> u8 {
        self.data[27] & 0x1f
    }
    pub fn cipher(&self) -> u8 {
        (self.data[18] >> 3) & 7
    }
    pub fn hops(&self) -> u8 {
        self.data[18] & 7
    }
    pub fn extended(&self) -> bool {
        self.data[18] & 0x80 != 0
    }
    pub fn fragmented(&self) -> bool {
        self.data[18] & 0x40 != 0
    }
    pub fn payload(&self) -> &[u8] {
        &self.data[MIN_SIZE..]
    }
    pub fn compressed(&self) -> bool {
        self.data[27] & 0x80 != 0
    }
    pub fn set_fragmented(&mut self, value: bool) {
        self.data[18] = (self.data[18] & !0x40) | (u8::from(value) << 6);
    }
    pub fn trusted_id(&self) -> u64 {
        u64::from_be_bytes(self.data[19..27].try_into().unwrap())
    }
    pub fn set_trusted(&mut self, id: u64) {
        self.set_cipher(2);
        self.data[19..27].copy_from_slice(&id.to_be_bytes());
    }
    fn set_cipher(&mut self, value: u8) {
        self.data[18] = (self.data[18] & 0xc7) | (value << 3);
    }

    pub fn compress(&mut self) -> Result<()> {
        if self.compressed() {
            return Err(INVALID.to_owned());
        }
        let compressed = lz4_flex::block::compress(self.payload());
        if compressed.len() < self.payload().len() {
            self.data.truncate(MIN_SIZE);
            self.data[27] |= 0x80;
            self.data.extend_from_slice(&compressed);
        }
        Ok(())
    }

    pub fn uncompress(&mut self) -> Result<()> {
        if !self.compressed() {
            return Ok(());
        }
        let mut decoded = vec![0; MAX_SIZE - MIN_SIZE];
        let size = lz4_flex::block::decompress_into(self.payload(), &mut decoded)
            .map_err(|_| INVALID.to_owned())?;
        if size == 0 {
            return Err(INVALID.to_owned());
        }
        self.data.truncate(MIN_SIZE);
        self.data[27] &= 0x7f;
        self.data.extend_from_slice(&decoded[..size]);
        Ok(())
    }

    fn salsa(&self, keys: &Keys) -> (Salsa12, Poly1305) {
        let mut mangled = Zeroizing::new([0u8; 32]);
        mangled.copy_from_slice(&keys.master[..32]);
        for (byte, mask) in mangled[..18].iter_mut().zip(&self.data) {
            *byte ^= mask;
        }
        mangled[18] ^= self.data[18] & 0xf8;
        mangled[19] ^= self.data.len() as u8;
        mangled[20] ^= (self.data.len() >> 8) as u8;
        let mut stream = Salsa12::new_from_slices(mangled.as_ref(), &self.data[..8]).unwrap();
        let mut first = Zeroizing::new([0u8; 64]);
        stream.apply_keystream(first.as_mut());
        (stream, Poly1305::new_from_slice(&first[..32]).unwrap())
    }

    fn extended_crypt(&mut self, key: &[u8; 32]) {
        let mut iv = [0u8; 16];
        iv[..12].copy_from_slice(&self.data[..12]);
        Ctr128BE::<Aes256>::new_from_slices(key, &iv)
            .unwrap()
            .apply_keystream(&mut self.data[19..]);
    }

    pub fn crypt_field(&mut self, keys: &Keys, start: usize, length: usize) -> Result<()> {
        let mut nonce = self.id().to_be_bytes();
        nonce[7] &= 0xf8;
        let end = start.checked_add(length).ok_or(INVALID)?;
        let field = self.data.get_mut(start..end).ok_or(INVALID)?;
        Salsa12::new_from_slices(&keys.master[..32], &nonce)
            .unwrap()
            .apply_keystream(field);
        Ok(())
    }

    pub fn seal(&mut self, keys: &Keys, protection: Protection<'_>) -> Result<()> {
        if matches!(protection, Protection::Aes) {
            self.set_cipher(3);
            let (header, data) = self.data.split_at_mut(27);
            let opaque = keys.aes().seal(&header[..8], &header[8..19], data);
            header[..8].copy_from_slice(&opaque[..8]);
            header[19..].copy_from_slice(&opaque[8..]);
            return Ok(());
        }
        if matches!(protection, Protection::Extended(_)) {
            if self.data.len() + 32 > MAX_SIZE {
                return Err(INVALID.to_owned());
            }
            self.data[18] |= 0x80;
        }
        let encrypt = matches!(protection, Protection::Salsa);
        self.set_cipher(u8::from(encrypt));
        let (mut stream, auth) = self.salsa(keys);
        if encrypt {
            stream.apply_keystream(&mut self.data[27..]);
        }
        let tag = auth.compute_unpadded(&self.data[27..]);
        self.data[19..27].copy_from_slice(&tag[..8]);
        if let Protection::Extended(peer) = protection {
            let mut secret = Zeroizing::new([0u8; 32]);
            getrandom::fill(secret.as_mut()).map_err(|error| error.to_string())?;
            let public = x25519(*secret, X25519_BASEPOINT_BYTES);
            let key = derive_key(*secret, peer.public_key()[..32].try_into().unwrap())?;
            self.extended_crypt(&key);
            self.data.extend_from_slice(&public);
        }
        Ok(())
    }

    pub fn open(&mut self, keys: &Keys, local: &Identity) -> Result<()> {
        let suite = self.cipher();
        if self.extended() && suite == 0 {
            if self.data.len() < MIN_SIZE + 32 {
                return Err(INVALID.to_owned());
            }
            let size = self.data.len() - 32;
            let secret = local
                .agree_key(self.data[size..].try_into().unwrap())
                .map_err(|_| INVALID.to_owned())?;
            self.data.truncate(size);
            self.extended_crypt(&secret);
        }
        if suite == 3 {
            let (header, data) = self.data.split_at_mut(27);
            let mut opaque = [0; 16];
            opaque[..8].copy_from_slice(&header[..8]);
            opaque[8..].copy_from_slice(&header[19..]);
            let mut aad: [u8; 11] = header[8..19].try_into().unwrap();
            aad[10] &= 0xf8;
            if !keys.aes().open(opaque, &aad, data) {
                return Err(INVALID.to_owned());
            }
            return Ok(());
        }
        if suite > 1 {
            return Err(format!("unsupported ZeroTier cipher: {suite}"));
        }
        let (mut stream, auth) = self.salsa(keys);
        let tag = auth.compute_unpadded(&self.data[27..]);
        if !bool::from(self.data[19..27].ct_eq(&tag[..8])) {
            return Err(INVALID.to_owned());
        }
        if suite == 1 {
            stream.apply_keystream(&mut self.data[27..]);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn payload_limits_and_malformed_lz4_blocks_are_checked() {
        for size in [0, 15, 16, MIN_SIZE - 1, MAX_SIZE + 1] {
            assert!(Packet::parse(vec![0; size]).is_err());
        }
        let mut packet = Packet::new(1, 2, verb::ECHO, &vec![0; MAX_SIZE - MIN_SIZE]).unwrap();
        packet.compress().unwrap();
        assert!(packet.compressed());
        assert!(packet.compress().is_err());
        packet.uncompress().unwrap();
        assert_eq!(packet.bytes().len(), MAX_SIZE);
        let mut oversized = Packet::new(
            1,
            2,
            verb::ECHO | 0x80,
            &lz4_flex::block::compress(&vec![0; MAX_SIZE]),
        )
        .unwrap();
        assert!(oversized.uncompress().is_err());
    }

    #[test]
    fn only_a_valid_tag_opens_the_packet() {
        let local = Identity::parse(&format!("0000000001:0:{}", "00".repeat(64))).unwrap();
        let keys = Keys::new(Zeroizing::new([0xab; 48]));
        let mut packet = Packet::new(1, 2, verb::FRAME, b"ethernet").unwrap();
        packet.set_id(0x0123456789abcdef);
        for mode in [
            Protection::Authenticated,
            Protection::Salsa,
            Protection::Aes,
        ] {
            let mut sealed = packet.clone();
            sealed.seal(&keys, mode).unwrap();
            for index in [0, 8, 13, 19, 27, 28] {
                let mut corrupted = sealed.clone();
                corrupted.data[index] ^= 1;
                assert!(corrupted.open(&keys, &local).is_err());
            }
            sealed.open(&keys, &local).unwrap();
            assert_eq!(sealed.payload(), packet.payload());
        }
        packet.set_trusted(123);
        assert!(packet.open(&keys, &local).is_err());
    }
}
