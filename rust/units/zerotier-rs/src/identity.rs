// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

use std::{fmt, sync::Arc};

use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use salsa20::{
    Salsa20,
    cipher::{KeyIvInit, StreamCipher},
};
use sha2::{Digest, Sha512};
use subtle::ConstantTimeEq;
use x25519_dalek::{X25519_BASEPOINT_BYTES, x25519};
use zeroize::{Zeroize, Zeroizing};

use crate::{Result, address::from_bytes, address_bytes, is_reserved, parse_address};

const INVALID: &str = "invalid ZeroTier identity";
const PRIVATE: &str = "ZeroTier identity has no private key";
const MEMORY: usize = 2 * 1024 * 1024;
const THRESHOLD: u8 = 17;

#[derive(Clone)]
pub struct Identity {
    pub address: u64,
    public: [u8; 64],
    secret: Option<Arc<Zeroizing<[u8; 64]>>>,
}

impl fmt::Debug for Identity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Identity")
            .field("address", &format_args!("{:010x}", self.address))
            .finish()
    }
}

impl PartialEq for Identity {
    fn eq(&self, other: &Self) -> bool {
        self.address == other.address && self.public == other.public
    }
}

impl Eq for Identity {}

fn public_keys(secret: &[u8; 64]) -> [u8; 64] {
    let mut public = [0; 64];
    public[..32].copy_from_slice(&x25519(
        secret[..32].try_into().unwrap(),
        X25519_BASEPOINT_BYTES,
    ));
    let key = SigningKey::from_bytes(secret[32..].try_into().unwrap());
    public[32..].copy_from_slice(key.verifying_key().as_bytes());
    public
}

impl Identity {
    pub fn generate() -> Result<Self> {
        let mut seed = Zeroizing::new([0; 64]);
        getrandom::fill(seed.as_mut()).map_err(|error| error.to_string())?;
        Self::generate_from(seed)
    }

    fn generate_from(mut secret: Zeroizing<[u8; 64]>) -> Result<Self> {
        let mut public = public_keys(&secret);
        let mut scratch = vec![0; MEMORY];
        loop {
            let digest = identity_hash(&public, &mut scratch);
            let address = from_bytes(digest[59..].try_into().unwrap());
            if digest[0] < THRESHOLD && !is_reserved(address) {
                return Ok(Self {
                    address,
                    public,
                    secret: Some(Arc::new(secret)),
                });
            }
            for (start, step) in [(8, 1), (16, u64::MAX)] {
                let word = &mut secret[start..start + 8];
                let next = u64::from_le_bytes((&*word).try_into().unwrap()).wrapping_add(step);
                word.copy_from_slice(&next.to_le_bytes());
            }
            public[..32].copy_from_slice(&x25519(
                secret[..32].try_into().unwrap(),
                X25519_BASEPOINT_BYTES,
            ));
        }
    }

    pub fn parse(value: &str) -> Result<Self> {
        let mut fields = value.trim().split(':');
        let address =
            parse_address(fields.next().unwrap_or_default()).map_err(|_| INVALID.to_owned())?;
        if fields.next() != Some("0") {
            return Err(INVALID.to_owned());
        }
        let mut public = [0; 64];
        hex::decode_to_slice(fields.next().unwrap_or_default(), &mut public)
            .map_err(|_| INVALID.to_owned())?;
        let mut identity = Self {
            address,
            public,
            secret: None,
        };
        if let Some(value) = fields.next() {
            if fields.next().is_some() {
                return Err(INVALID.to_owned());
            }
            let mut secret = Zeroizing::new([0; 64]);
            hex::decode_to_slice(value, secret.as_mut()).map_err(|_| INVALID.to_owned())?;
            identity.install_secret(secret)?;
        }
        Ok(identity)
    }

    pub fn parse_binary(bytes: &[u8]) -> Result<(Self, usize)> {
        if bytes.len() < 71 || bytes[5] != 0 {
            return Err(INVALID.to_owned());
        }
        let mut identity = Self {
            address: from_bytes(bytes[..5].try_into().unwrap()),
            public: bytes[6..70].try_into().unwrap(),
            secret: None,
        };
        match bytes[70] {
            0 => Ok((identity, 71)),
            64 if bytes.len() >= 135 => {
                identity.install_secret(Zeroizing::new(bytes[71..135].try_into().unwrap()))?;
                Ok((identity, 135))
            }
            _ => Err(INVALID.to_owned()),
        }
    }

    fn install_secret(&mut self, secret: Zeroizing<[u8; 64]>) -> Result<()> {
        if !bool::from(public_keys(&secret).ct_eq(&self.public)) {
            return Err(INVALID.to_owned());
        }
        self.secret = Some(Arc::new(secret));
        Ok(())
    }

    pub fn validate(&self) -> Result<()> {
        if is_reserved(self.address) {
            return Err(INVALID.to_owned());
        }
        let digest = identity_hash(&self.public, &mut vec![0; MEMORY]);
        if digest[0] >= THRESHOLD || !bool::from(digest[59..].ct_eq(&address_bytes(self.address))) {
            return Err(INVALID.to_owned());
        }
        Ok(())
    }

    pub fn public_key(&self) -> &[u8; 64] {
        &self.public
    }

    pub fn has_private(&self) -> bool {
        self.secret.is_some()
    }

    pub fn public(&self) -> Self {
        Self {
            address: self.address,
            public: self.public,
            secret: None,
        }
    }

    pub fn public_string(&self) -> String {
        format!("{:010x}:0:{}", self.address, hex::encode(self.public))
    }

    pub fn secret_string(&self) -> Result<Zeroizing<String>> {
        let secret = self.secret.as_ref().ok_or(PRIVATE)?;
        let mut value = Zeroizing::new(self.public_string());
        value.reserve_exact(129);
        value.push(':');
        let encoded = Zeroizing::new(hex::encode(secret.as_ref()));
        value.push_str(&encoded);
        Ok(value)
    }

    pub fn append_binary(&self, buffer: &mut Vec<u8>, include_private: bool) {
        buffer.extend_from_slice(&address_bytes(self.address));
        buffer.push(0);
        buffer.extend_from_slice(&self.public);
        if include_private && let Some(secret) = &self.secret {
            buffer.push(64);
            buffer.extend_from_slice(secret.as_ref().as_ref());
        } else {
            buffer.push(0);
        }
    }

    pub fn agree(&self, peer: &Self) -> Result<Zeroizing<[u8; 48]>> {
        self.agree_key(peer.public[..32].try_into().unwrap())
    }

    pub fn agree_key<const N: usize>(&self, public: [u8; 32]) -> Result<Zeroizing<[u8; N]>> {
        let secret = self.secret.as_ref().ok_or(PRIVATE)?;
        derive_key(secret[..32].try_into().unwrap(), public)
    }

    pub fn sign(&self, message: &[u8]) -> Result<[u8; 96]> {
        let secret = self.secret.as_ref().ok_or(PRIVATE)?;
        let key = SigningKey::from_bytes(secret[32..].try_into().unwrap());
        let digest = Sha512::digest(message);
        let mut signature = [0; 96];
        signature[..64].copy_from_slice(&key.sign(&digest[..32]).to_bytes());
        signature[64..].copy_from_slice(&digest[..32]);
        Ok(signature)
    }

    pub fn verify(&self, message: &[u8], signature: &[u8]) -> bool {
        verify(&self.public, message, signature)
    }
}

pub(crate) fn derive_key<const N: usize>(
    private: [u8; 32],
    public: [u8; 32],
) -> Result<Zeroizing<[u8; N]>> {
    let raw = Zeroizing::new(x25519(private, public));
    if bool::from(raw.ct_eq(&[0; 32])) || N > 64 {
        return Err(INVALID.to_owned());
    }
    let mut digest = Sha512::digest(raw.as_ref());
    let mut key = Zeroizing::new([0; N]);
    key.copy_from_slice(&digest[..N]);
    digest.as_mut_slice().zeroize();
    Ok(key)
}

pub(crate) fn verify(public: &[u8; 64], message: &[u8], signature: &[u8]) -> bool {
    if signature.len() != 96 {
        return false;
    }
    let digest = Sha512::digest(message);
    if !bool::from(signature[64..].ct_eq(&digest[..32])) {
        return false;
    }
    let Ok(verifier) = VerifyingKey::from_bytes(public[32..].try_into().unwrap()) else {
        return false;
    };
    verifier
        .verify(
            &digest[..32],
            &Signature::from_bytes(signature[..64].try_into().unwrap()),
        )
        .is_ok()
}

// Each 64-byte Salsa20 block is XORed with the preceding result. The second
// phase indexes words in big endian order and continues the same stream.
fn identity_hash(public: &[u8; 64], memory: &mut [u8]) -> [u8; 64] {
    let mut digest: [u8; 64] = Sha512::digest(public).into();
    let mut cipher = Salsa20::new_from_slices(&digest[..32], &digest[32..40]).unwrap();
    memory.fill(0);
    cipher.apply_keystream(memory);
    for offset in (64..MEMORY).step_by(64) {
        let (prev, rest) = memory.split_at_mut(offset);
        for (byte, old) in rest[..64].iter_mut().zip(&prev[offset - 64..]) {
            *byte ^= old;
        }
    }
    for offset in (0..MEMORY).step_by(16) {
        let a = (memory[offset + 7] as usize & 7) * 8;
        let b = (u64::from_be_bytes(memory[offset + 8..offset + 16].try_into().unwrap()) as usize
            % (MEMORY / 8))
            * 8;
        digest[a..a + 8].swap_with_slice(&mut memory[b..b + 8]);
        cipher.apply_keystream(&mut digest);
    }
    digest
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn invalid_private_seeds_and_truncated_wire_identities_are_rejected() {
        let seed = [0x37u8; 64];
        let public = public_keys(&seed);
        let identity = Identity {
            address: 17,
            public,
            secret: Some(Arc::new(Zeroizing::new(seed))),
        };
        let mut wire = Vec::new();
        identity.append_binary(&mut wire, true);
        for length in 0..wire.len() {
            assert!(Identity::parse_binary(&wire[..length]).is_err());
        }
        wire[96] ^= 1;
        assert!(Identity::parse_binary(&wire).is_err());
        assert!(identity.public().sign(b"no private material").is_err());
        assert!(identity.public().agree(&identity).is_err());
        assert!(identity.agree_key::<32>([0; 32]).is_err());
        assert!(!format!("{identity:?}").contains(&hex::encode(seed)));
    }

    #[test]
    fn proof_of_work_is_bound_to_the_public_identity() {
        let seed = Zeroizing::new(std::array::from_fn(|i| i as u8));
        let mut id = Identity::generate_from(seed).unwrap();
        id.validate().unwrap();
        assert!(
            Identity::parse(&id.secret_string().unwrap())
                .unwrap()
                .has_private()
        );
        id.address ^= 1;
        assert!(id.validate().is_err());
    }
}
