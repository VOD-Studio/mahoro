//! MD5 and SHA-1 digests and HMACs used by legacy transport protocols.

use hmac::{Hmac, KeyInit, Mac};
use md5::{Digest, Md5};
use sha1::Sha1;

#[derive(Clone, Copy)]
pub enum DigestKind {
    Md5,
    Sha1,
}

impl DigestKind {
    pub fn sum(self, data: &[u8]) -> Vec<u8> {
        match self {
            Self::Md5 => Md5::digest(data).to_vec(),
            Self::Sha1 => Sha1::digest(data).to_vec(),
        }
    }

    /// Returns the first N bytes of the HMAC. N must fit the chosen digest.
    pub fn tag<const N: usize>(self, key: &[u8], data: &[u8]) -> [u8; N] {
        let mut tag = [0; N];
        // INFALLIBLE: HMAC accepts any key length.
        match self {
            Self::Md5 => {
                let mut mac = Hmac::<Md5>::new_from_slice(key).expect("valid HMAC key");
                mac.update(data);
                tag.copy_from_slice(&mac.finalize().into_bytes()[..N]);
            }
            Self::Sha1 => {
                let mut mac = Hmac::<Sha1>::new_from_slice(key).expect("valid HMAC key");
                mac.update(data);
                tag.copy_from_slice(&mac.finalize().into_bytes()[..N]);
            }
        }
        tag
    }
}
