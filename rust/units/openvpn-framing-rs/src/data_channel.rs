//! An OpenVPN data epoch using the negotiated cipher suite.

use std::io;

use crate::cipher_policy::DataCipher;
use crate::key_method::SessionKeys;
use crate::{data_aead, data_cbc};

pub struct DataChannel(CipherChannel);

enum CipherChannel {
    Aead(data_aead::DataChannel),
    Cbc(data_cbc::DataChannel),
}

impl DataChannel {
    pub fn new(
        keys: &SessionKeys,
        cipher: DataCipher,
        auth: &str,
        peer_id: Option<u32>,
        key_id: u8,
    ) -> io::Result<Self> {
        let channel = match cipher.aead_suite() {
            Some(suite) => {
                CipherChannel::Aead(data_aead::DataChannel::new(keys, suite, peer_id, key_id)?)
            }
            None => CipherChannel::Cbc(data_cbc::DataChannel::new(
                keys, cipher, auth, peer_id, key_id,
            )?),
        };
        Ok(Self(channel))
    }

    pub fn encrypt(&mut self, packet: &[u8]) -> io::Result<Vec<u8>> {
        match &mut self.0 {
            CipherChannel::Aead(channel) => channel.encrypt(packet),
            CipherChannel::Cbc(channel) => channel.encrypt(packet),
        }
    }

    pub fn decrypt(&mut self, packet: &[u8]) -> io::Result<Vec<u8>> {
        match &mut self.0 {
            CipherChannel::Aead(channel) => channel.decrypt(packet),
            CipherChannel::Cbc(channel) => channel.decrypt(packet),
        }
    }
}
