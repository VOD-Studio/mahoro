use std::io;

use aes::Aes192;
use aes_gcm::aead::consts::U12;
use aes_gcm::{AeadInOut, Aes128Gcm, Aes256Gcm, AesGcm, KeyInit, Nonce, Tag};
use chacha20poly1305::ChaCha20Poly1305;
use zeroize::Zeroizing;

use super::TAG_SIZE;
use crate::invalid;
use crate::key_method::DirectionKeys;

type Aes192Gcm = AesGcm<Aes192, U12>;

#[derive(Clone, Copy)]
pub enum Suite {
    Aes128Gcm,
    Aes192Gcm,
    Aes256Gcm,
    ChaCha20Poly1305,
}

enum Cipher {
    Aes128(Box<Aes128Gcm>),
    Aes192(Box<Aes192Gcm>),
    Aes256(Box<Aes256Gcm>),
    ChaCha(ChaCha20Poly1305),
}

pub(super) struct Direction {
    cipher: Cipher,
    implicit_iv: Zeroizing<[u8; 8]>,
}

impl Direction {
    pub(super) fn new(suite: Suite, keys: &DirectionKeys) -> io::Result<Self> {
        let key = keys.cipher.as_slice();
        let cipher = match suite {
            Suite::Aes128Gcm => {
                Aes128Gcm::new_from_slice(key).map(|key| Cipher::Aes128(Box::new(key)))
            }
            Suite::Aes192Gcm => {
                Aes192Gcm::new_from_slice(key).map(|key| Cipher::Aes192(Box::new(key)))
            }
            Suite::Aes256Gcm => {
                Aes256Gcm::new_from_slice(key).map(|key| Cipher::Aes256(Box::new(key)))
            }
            Suite::ChaCha20Poly1305 => ChaCha20Poly1305::new_from_slice(key).map(Cipher::ChaCha),
        }
        .map_err(|_| invalid("invalid OpenVPN AEAD key length"))?;
        let mut implicit_iv = Zeroizing::new([0; 8]);
        implicit_iv.copy_from_slice(&keys.hmac[..8]);
        Ok(Self {
            cipher,
            implicit_iv,
        })
    }

    pub(super) fn seal(&self, id: &[u8; 4], aad: &[u8], body: &mut [u8]) -> io::Result<Tag> {
        let nonce = self.nonce(id);
        let input = body.into();
        let result = match &self.cipher {
            Cipher::Aes128(cipher) => cipher.encrypt_inout_detached(&nonce, aad, input),
            Cipher::Aes192(cipher) => cipher.encrypt_inout_detached(&nonce, aad, input),
            Cipher::Aes256(cipher) => cipher.encrypt_inout_detached(&nonce, aad, input),
            Cipher::ChaCha(cipher) => cipher.encrypt_inout_detached(&nonce, aad, input),
        };
        result.map_err(|_| invalid("unable to encode OpenVPN AEAD packet"))
    }

    pub(super) fn open(
        &self,
        id: &[u8; 4],
        aad: &[u8],
        tag: &[u8; TAG_SIZE],
        body: &mut [u8],
    ) -> io::Result<()> {
        let nonce = self.nonce(id);
        let tag = tag.into();
        let input = body.into();
        let result = match &self.cipher {
            Cipher::Aes128(cipher) => cipher.decrypt_inout_detached(&nonce, aad, input, tag),
            Cipher::Aes192(cipher) => cipher.decrypt_inout_detached(&nonce, aad, input, tag),
            Cipher::Aes256(cipher) => cipher.decrypt_inout_detached(&nonce, aad, input, tag),
            Cipher::ChaCha(cipher) => cipher.decrypt_inout_detached(&nonce, aad, input, tag),
        };
        result.map_err(|_| invalid("OpenVPN data authentication failed"))
    }

    fn nonce(&self, packet_id: &[u8; 4]) -> Nonce<U12> {
        let mut nonce = Nonce::<U12>::default();
        nonce[..4].copy_from_slice(packet_id);
        nonce[4..].copy_from_slice(self.implicit_iv.as_slice());
        nonce
    }
}
