// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! ZeroTier protocol 12 uses a folded GMAC and AES-encrypted synthetic IV.

use aes::{
    Aes256, Block,
    cipher::{BlockCipherDecrypt, BlockCipherEncrypt, InnerIvInit, KeyInit, StreamCipher},
};
use ctr::{Ctr128BE, CtrCore};
use ghash::{GHash, universal_hash::UniversalHash};
use hmac::{Hmac, Mac};
use sha2::Sha384;
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, Zeroizing};

pub(super) struct Keys {
    auth: Aes256,
    hash: GHash,
    encryption: Aes256,
}

fn derive(secret: &[u8; 48], label: u8) -> Zeroizing<[u8; 32]> {
    let mut input = [0; 13];
    input[4..7].copy_from_slice(&[b'Z', b'T', label]);
    input[9..].copy_from_slice(&384u32.to_be_bytes());
    let mut mac = Hmac::<Sha384>::new_from_slice(secret).unwrap();
    mac.update(&input);
    let mut derived = mac.finalize().into_bytes();
    let key = Zeroizing::new(derived[..32].try_into().unwrap());
    derived.as_mut_slice().zeroize();
    key
}

impl Keys {
    pub(super) fn new(secret: &[u8; 48]) -> Self {
        let auth = Aes256::new_from_slice(derive(secret, b'0').as_ref()).unwrap();
        let encryption_key = derive(secret, b'1');
        let encryption = Aes256::new_from_slice(encryption_key.as_ref()).unwrap();
        let mut h = Block::default();
        auth.encrypt_block(&mut h);
        let hash = GHash::new(&h);
        Self {
            auth,
            hash,
            encryption,
        }
    }

    fn folded(&self, iv: &[u8], header: &[u8], payload: &[u8]) -> [u8; 8] {
        // Go authenticates (pad16(header) || payload) as one AAD field.
        let mut hash = self.hash.clone();
        hash.update_padded(header);
        hash.update_padded(payload);
        let mut length = [0; 16];
        let bits = ((header.len().next_multiple_of(16) + payload.len()) as u64) * 8;
        length[..8].copy_from_slice(&bits.to_be_bytes());
        hash.update_padded(&length);
        let sum = hash.finalize();
        let mut mask = Block::default();
        mask[..8].copy_from_slice(iv);
        mask[15] = 1;
        self.auth.encrypt_block(&mut mask);
        std::array::from_fn(|i| mask[i] ^ sum[i] ^ mask[i + 8] ^ sum[i + 8])
    }

    fn crypt(&self, mut opaque: [u8; 16], payload: &mut [u8]) {
        opaque[12] &= 0x7f;
        let core = CtrCore::inner_iv_init(self.encryption.clone(), &opaque.into());
        Ctr128BE::<Aes256>::from_core(core).apply_keystream(payload);
    }

    pub(super) fn seal(&self, iv: &[u8], header: &[u8], payload: &mut [u8]) -> [u8; 16] {
        let mut opaque = Block::default();
        opaque[..8].copy_from_slice(iv);
        opaque[8..].copy_from_slice(&self.folded(iv, header, payload));
        self.encryption.encrypt_block(&mut opaque);
        self.crypt(opaque.into(), payload);
        opaque.into()
    }

    pub(super) fn open(&self, opaque: [u8; 16], header: &[u8], payload: &mut [u8]) -> bool {
        let mut synthetic = Block::from(opaque);
        self.encryption.decrypt_block(&mut synthetic);
        self.crypt(opaque, payload);
        let tag = self.folded(&synthetic[..8], header, payload);
        if !bool::from(synthetic[8..].ct_eq(&tag)) {
            payload.zeroize();
            return false;
        }
        true
    }
}
