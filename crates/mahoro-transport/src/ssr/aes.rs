use aes::Aes128;
use aes::cipher::BlockCipherEncrypt;
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use hmac::{Hmac, KeyInit, Mac};
use md5::{Digest, Md5};
use rand::RngExt;
use sha1::Sha1;

use crate::shadowsocks::evp_bytes_to_key_md5;

#[derive(Clone, Copy)]
pub(super) enum DigestKind {
    Md5,
    Sha1,
}

impl DigestKind {
    fn salt(self) -> &'static str {
        match self {
            Self::Md5 => "auth_aes128_md5",
            Self::Sha1 => "auth_aes128_sha1",
        }
    }

    pub(super) fn tag<const N: usize>(self, key: &[u8], data: &[u8]) -> [u8; N] {
        const MAX_TAG: usize = 16;
        debug_assert!(N <= MAX_TAG);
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

pub(super) struct AuthAes128 {
    pub(super) digest: DigestKind,
    pub(super) user_id: [u8; 4],
    pub(super) user_key: Vec<u8>,
    metadata_cipher: Aes128,
}

impl AuthAes128 {
    pub(super) fn new(digest: DigestKind, key: &[u8], param: &[u8]) -> Self {
        let mut fields = param.splitn(3, |&byte| byte == b':');
        let user = fields
            .next()
            .filter(|id| id.iter().all(u8::is_ascii_digit))
            .and_then(|id| std::str::from_utf8(id).ok()?.parse::<u32>().ok())
            .zip(fields.next());
        let (user_id, user_key) = match user {
            Some((id, secret)) => {
                let key = match digest {
                    DigestKind::Md5 => Md5::digest(secret).to_vec(),
                    DigestKind::Sha1 => Sha1::digest(secret).to_vec(),
                };
                (id.to_le_bytes(), key)
            }
            None => (rand::random(), key.to_vec()),
        };
        let mut password = STANDARD.encode(&user_key);
        password.push_str(digest.salt());
        let aes_key = evp_bytes_to_key_md5(password.as_bytes(), 16);
        // INFALLIBLE: the KDF above derives a 16-byte AES-128 key.
        let metadata_cipher = Aes128::new_from_slice(&aes_key).expect("valid AES-128 key length");
        Self {
            digest,
            user_id,
            user_key,
            metadata_cipher,
        }
    }

    pub(super) fn header(
        &self,
        mut metadata: [u8; 16],
        target: &[u8],
        iv_and_key: &[u8],
    ) -> Vec<u8> {
        let pad = rand::rng().random_range(0..if target.len() > 400 { 512 } else { 1024 });
        let length = 35 + pad + target.len();
        metadata[12..14].copy_from_slice(&(length as u16).to_le_bytes());
        metadata[14..16].copy_from_slice(&(pad as u16).to_le_bytes());
        // One block of CBC with an all-zero IV equals the AES block operation.
        self.metadata_cipher.encrypt_block((&mut metadata).into());

        let mut frame = Vec::with_capacity(length);
        frame.push(rand::random());
        frame.extend_from_slice(&self.digest.tag::<6>(iv_and_key, &frame));
        frame.extend_from_slice(&self.user_id);
        frame.extend_from_slice(&metadata);
        frame.extend_from_slice(&self.digest.tag::<4>(iv_and_key, &frame[7..]));
        let start = frame.len();
        frame.resize(start + pad, 0);
        rand::rng().fill(&mut frame[start..]);
        frame.extend_from_slice(target);
        frame.extend_from_slice(&self.digest.tag::<4>(&self.user_key, &frame));
        frame
    }

    pub(super) fn frame_tag<const N: usize>(&self, sequence: u32, data: &[u8]) -> [u8; N] {
        let mut key = [0; 36];
        let end = self.user_key.len() + 4;
        key[..self.user_key.len()].copy_from_slice(&self.user_key);
        key[self.user_key.len()..end].copy_from_slice(&sequence.to_le_bytes());
        self.digest.tag::<N>(&key[..end], data)
    }
}

pub(super) fn padding_length(payload: usize, write_len: usize) -> usize {
    if write_len >= 32 * 1024 - 9 {
        return 0;
    }
    let mss = 1460;
    let available = mss - payload as i32 - 9;
    let limit = match available {
        0 => return 0,
        value if value > 0 => value as usize,
        value if value > -mss => (value + mss) as usize,
        _ => 32,
    };
    rand::rng().random_range(0..limit)
}
