//! AES-CBC with HMAC for an OpenVPN data-channel epoch.

use std::io;

use aes::cipher::block_padding::Pkcs7;
use aes::cipher::{BlockModeDecrypt, BlockModeEncrypt, KeyIvInit};
use aes::{Aes128, Aes192, Aes256};
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

use crate::cipher_policy::DataCipher;
use crate::data_epoch::DataEpoch;
use crate::invalid;
use crate::key_method::{DirectionKeys, SessionKeys};
use crate::tls_auth::Digest;

const BLOCK_LEN: usize = 16;
const MAX_TAG_LEN: usize = 64;

struct Direction {
    cipher: Zeroizing<Vec<u8>>,
    hmac: Zeroizing<Vec<u8>>,
}

impl Direction {
    fn new(keys: &DirectionKeys, cipher_size: usize, tag_size: usize) -> io::Result<Self> {
        if keys.cipher.len() != cipher_size {
            return Err(invalid("invalid OpenVPN AES-CBC key length"));
        }
        Ok(Self {
            cipher: keys.cipher.clone(),
            hmac: Zeroizing::new(keys.hmac[..tag_size].to_vec()),
        })
    }
}

pub struct DataChannel {
    suite: DataCipher,
    digest: Digest,
    send: Direction,
    receive: Direction,
    epoch: DataEpoch,
}

impl DataChannel {
    pub fn new(
        keys: &SessionKeys,
        suite: DataCipher,
        auth: &str,
        peer_id: Option<u32>,
        key_id: u8,
    ) -> io::Result<Self> {
        if suite.aead_suite().is_some() {
            return Err(invalid("OpenVPN CBC channel requires an AES-CBC cipher"));
        }
        let digest = Digest::parse(auth).map_err(|_| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "unsupported OpenVPN CBC authentication digest",
            )
        })?;
        Ok(Self {
            suite,
            send: Direction::new(&keys.send, suite.key_length(), digest.size())?,
            receive: Direction::new(&keys.receive, suite.key_length(), digest.size())?,
            digest,
            epoch: DataEpoch::new(peer_id, key_id)?,
        })
    }

    pub fn encrypt(&mut self, body: &[u8]) -> io::Result<Vec<u8>> {
        let id = self.epoch.next_id()?;
        let size = id.len() + body.len();
        let padded = (size / BLOCK_LEN + 1) * BLOCK_LEN;
        let tag_size = self.digest.size();
        let mut packet = Vec::with_capacity(4 + tag_size + BLOCK_LEN + padded);
        let header = self.epoch.append_header(&mut packet);
        packet.resize(header + tag_size + BLOCK_LEN + padded, 0);
        let (tag, authenticated) = packet[header..].split_at_mut(tag_size);
        let (iv, encrypted) = authenticated.split_at_mut(BLOCK_LEN);
        getrandom::fill(iv).map_err(io::Error::other)?;
        encrypted[..id.len()].copy_from_slice(&id);
        encrypted[id.len()..size].copy_from_slice(body);
        let key = self.send.cipher.as_slice();
        let result = match self.suite {
            DataCipher::Aes128Cbc => cbc::Encryptor::<Aes128>::new_from_slices(key, iv)
                .expect("validated CBC send key and IV")
                .encrypt_padded::<Pkcs7>(encrypted, size),
            DataCipher::Aes192Cbc => cbc::Encryptor::<Aes192>::new_from_slices(key, iv)
                .expect("validated CBC send key and IV")
                .encrypt_padded::<Pkcs7>(encrypted, size),
            DataCipher::Aes256Cbc => cbc::Encryptor::<Aes256>::new_from_slices(key, iv)
                .expect("validated CBC send key and IV")
                .encrypt_padded::<Pkcs7>(encrypted, size),
            _ => unreachable!("validated CBC suite"),
        };
        result.map_err(|_| invalid("invalid OpenVPN data padding"))?;
        self.digest.sign(&self.send.hmac, &[authenticated], tag);
        Ok(packet)
    }

    pub fn decrypt(&mut self, packet: &[u8]) -> io::Result<Vec<u8>> {
        let header = self.epoch.header_len(packet)?;
        let tag_size = self.digest.size();
        let authenticated_at = header + tag_size;
        if packet.len() < authenticated_at + BLOCK_LEN * 2 {
            return Err(invalid("OpenVPN CBC data packet too short"));
        }
        let tag = &packet[header..authenticated_at];
        let authenticated = &packet[authenticated_at..];
        let mut expected = [0; MAX_TAG_LEN];
        self.digest.sign(
            &self.receive.hmac,
            &[authenticated],
            &mut expected[..tag_size],
        );
        if !bool::from(tag.ct_eq(&expected[..tag_size])) {
            return Err(invalid("OpenVPN CBC data authentication failed"));
        }

        let (iv, encrypted) = authenticated.split_at(BLOCK_LEN);
        let mut body = Zeroizing::new(encrypted.to_vec());
        let key = self.receive.cipher.as_slice();
        let result = match self.suite {
            DataCipher::Aes128Cbc => cbc::Decryptor::<Aes128>::new_from_slices(key, iv)
                .expect("validated CBC receive key and IV")
                .decrypt_padded::<Pkcs7>(&mut body),
            DataCipher::Aes192Cbc => cbc::Decryptor::<Aes192>::new_from_slices(key, iv)
                .expect("validated CBC receive key and IV")
                .decrypt_padded::<Pkcs7>(&mut body),
            DataCipher::Aes256Cbc => cbc::Decryptor::<Aes256>::new_from_slices(key, iv)
                .expect("validated CBC receive key and IV")
                .decrypt_padded::<Pkcs7>(&mut body),
            _ => unreachable!("validated CBC suite"),
        };
        let (id, body) = result
            .ok()
            .and_then(|body| body.split_first_chunk::<4>())
            .ok_or_else(|| invalid("OpenVPN CBC data authentication failed"))?;
        self.epoch.accept_id(u32::from_be_bytes(*id))?;
        Ok(body.to_vec())
    }
}
