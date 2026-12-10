//! RFC 9001 and RFC 9369 packet protection for TLS traffic secrets from OpenSSL.

use bytes::BytesMut;
use quinn_proto_jls::crypto::{CryptoError, HeaderKey, KeyPair, Keys, PacketKey as QuinnPacketKey};
use ring::{aead, hkdf};
use zeroize::Zeroizing;

#[derive(Clone, Copy)]
pub(super) enum Cipher {
    Aes128,
    Aes256,
    ChaCha,
}

impl Cipher {
    pub(super) fn from_wire(suite: [u8; 2]) -> Option<Self> {
        match u16::from_be_bytes(suite) {
            0x1301 => Some(Self::Aes128),
            0x1302 => Some(Self::Aes256),
            0x1303 => Some(Self::ChaCha),
            _ => None,
        }
    }

    pub(super) fn secret_len(self) -> usize {
        match self {
            Self::Aes128 | Self::ChaCha => 32,
            Self::Aes256 => 48,
        }
    }

    fn algorithms(
        self,
    ) -> (
        &'static aead::Algorithm,
        &'static aead::quic::Algorithm,
        hkdf::Algorithm,
    ) {
        match self {
            Self::Aes128 => (&aead::AES_128_GCM, &aead::quic::AES_128, hkdf::HKDF_SHA256),
            Self::Aes256 => (&aead::AES_256_GCM, &aead::quic::AES_256, hkdf::HKDF_SHA384),
            Self::ChaCha => (
                &aead::CHACHA20_POLY1305,
                &aead::quic::CHACHA20,
                hkdf::HKDF_SHA256,
            ),
        }
    }
}

pub(super) struct Secrets {
    pub local: Zeroizing<Vec<u8>>,
    pub remote: Zeroizing<Vec<u8>>,
    pub cipher: Cipher,
    pub version2: bool,
}

impl Secrets {
    pub(super) fn keys(&self) -> Keys {
        Keys {
            header: KeyPair {
                local: Box::new(self.header(&self.local)),
                remote: Box::new(self.header(&self.remote)),
            },
            packet: self.packet_keys(),
        }
    }

    pub(super) fn updated_packet_keys(&mut self) -> KeyPair<Box<dyn QuinnPacketKey>> {
        let label = self.label(b"quic ku", b"quicv2 ku");
        let size = self.cipher.secret_len();
        self.local = self.expand(&self.local, label, size);
        self.remote = self.expand(&self.remote, label, size);
        self.packet_keys()
    }

    fn header(&self, secret: &[u8]) -> Header {
        let (aead, algorithm, _) = self.cipher.algorithms();
        let key = self.expand(secret, self.label(b"quic hp", b"quicv2 hp"), aead.key_len());
        Header(
            aead::quic::HeaderProtectionKey::new(algorithm, &key).expect("QUIC header key length"),
        )
    }

    fn packet_keys(&self) -> KeyPair<Box<dyn QuinnPacketKey>> {
        KeyPair {
            local: Box::new(self.packet(&self.local)),
            remote: Box::new(self.packet(&self.remote)),
        }
    }

    fn packet(&self, secret: &[u8]) -> PacketKey {
        let (algorithm, _, _) = self.cipher.algorithms();
        let key = self.expand(
            secret,
            self.label(b"quic key", b"quicv2 key"),
            algorithm.key_len(),
        );
        let mut iv = [0; aead::NONCE_LEN];
        iv.copy_from_slice(&self.expand(
            secret,
            self.label(b"quic iv", b"quicv2 iv"),
            aead::NONCE_LEN,
        ));
        PacketKey {
            key: aead::LessSafeKey::new(
                aead::UnboundKey::new(algorithm, &key).expect("QUIC packet key length"),
            ),
            iv,
            cipher: self.cipher,
        }
    }

    fn label(&self, v1: &'static [u8], v2: &'static [u8]) -> &'static [u8] {
        if self.version2 { v2 } else { v1 }
    }

    fn expand(&self, secret: &[u8], label: &[u8], size: usize) -> Zeroizing<Vec<u8>> {
        let (_, _, algorithm) = self.cipher.algorithms();
        let length = (size as u16).to_be_bytes();
        let label_len = [(b"tls13 ".len() + label.len()) as u8];
        let info = [&length[..], &label_len, b"tls13 ", label, &[0]];
        let prk = hkdf::Prk::new_less_safe(algorithm, secret);
        let mut output = Zeroizing::new(vec![0; size]);
        prk.expand(&info, KeyLength(size))
            .and_then(|okm| okm.fill(&mut output))
            .expect("valid QUIC HKDF label and key length");
        output
    }
}

struct KeyLength(usize);

impl hkdf::KeyType for KeyLength {
    fn len(&self) -> usize {
        self.0
    }
}

struct Header(aead::quic::HeaderProtectionKey);

impl Header {
    fn apply(&self, offset: usize, packet: &mut [u8], encrypt: bool) {
        let (header, sample) = packet.split_at_mut(offset + 4);
        let mask = self
            .0
            .new_mask(&sample[..self.0.algorithm().sample_len()])
            .expect("QUIC sample length");
        let first_mask = mask[0] & if header[0] & 0x80 != 0 { 0x0f } else { 0x1f };
        let first = if encrypt {
            header[0]
        } else {
            header[0] ^ first_mask
        };
        let number_len = usize::from(first & 0x03) + 1;
        header[0] ^= first_mask;
        for (byte, mask) in header[offset..offset + number_len]
            .iter_mut()
            .zip(&mask[1..])
        {
            *byte ^= mask;
        }
    }
}

impl HeaderKey for Header {
    fn decrypt(&self, offset: usize, packet: &mut [u8]) {
        self.apply(offset, packet, false);
    }
    fn encrypt(&self, offset: usize, packet: &mut [u8]) {
        self.apply(offset, packet, true);
    }
    fn sample_size(&self) -> usize {
        self.0.algorithm().sample_len()
    }
}

struct PacketKey {
    key: aead::LessSafeKey,
    iv: [u8; aead::NONCE_LEN],
    cipher: Cipher,
}

impl PacketKey {
    fn nonce(&self, packet: u64) -> aead::Nonce {
        let mut nonce = self.iv;
        for (byte, number) in nonce[4..].iter_mut().zip(packet.to_be_bytes()) {
            *byte ^= number;
        }
        aead::Nonce::assume_unique_for_key(nonce)
    }
}

impl QuinnPacketKey for PacketKey {
    fn encrypt(&self, packet: u64, bytes: &mut [u8], header_len: usize) {
        let (header, ciphertext) = bytes.split_at_mut(header_len);
        let (payload, tag) = ciphertext.split_at_mut(ciphertext.len() - self.tag_len());
        let sealed = self
            .key
            .seal_in_place_separate_tag(self.nonce(packet), aead::Aad::from(&*header), payload)
            .expect("QUIC packet length");
        tag.copy_from_slice(sealed.as_ref());
    }

    fn decrypt(
        &self,
        packet: u64,
        header: &[u8],
        payload: &mut BytesMut,
    ) -> Result<(), CryptoError> {
        let length = self
            .key
            .open_in_place(self.nonce(packet), aead::Aad::from(header), payload)
            .map_err(|_| CryptoError)?
            .len();
        payload.truncate(length);
        Ok(())
    }

    fn tag_len(&self) -> usize {
        self.key.algorithm().tag_len()
    }

    fn confidentiality_limit(&self) -> u64 {
        match self.cipher {
            Cipher::Aes128 | Cipher::Aes256 => 1 << 23,
            Cipher::ChaCha => u64::MAX,
        }
    }

    fn integrity_limit(&self) -> u64 {
        match self.cipher {
            Cipher::Aes128 | Cipher::Aes256 => 1 << 52,
            Cipher::ChaCha => 1 << 36,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn chacha_short_packets_and_key_updates_match_quic_vectors() {
        // Appendix A.5 of RFC 9001 and RFC 9369 uses the same secret and packet.
        let traffic = "9ac312a7f877468ebe69422748ad00a15443f18203a07d6060f688f30f21632b";
        for (version2, wire, updated) in [
            (
                false,
                "4cfe4189655e5cd55c41f69080575d7999c25a5bfb",
                "1223504755036d556342ee9361d253421a826c9ecdf3c7148684b36b714881f9",
            ),
            (
                true,
                "5558b1c60ae7b6b932bc27d786f4bc2bb20f2162ba",
                "c69374c49e3d2a9466fa689e49d476db5d0dfbc87d32ceeaa6343fd0ae4c7d88",
            ),
        ] {
            let mut secrets = Secrets {
                local: Zeroizing::new(hex::decode(traffic).unwrap()),
                remote: Zeroizing::new(hex::decode(traffic).unwrap()),
                cipher: Cipher::ChaCha,
                version2,
            };
            let keys = secrets.keys();
            let header = [0x42, 0x00, 0xbf, 0xf4];
            let mut packet = [0u8; 21];
            packet[..header.len()].copy_from_slice(&header);
            packet[header.len()] = 1;
            keys.packet
                .local
                .encrypt(654360564, &mut packet, header.len());
            keys.header.local.encrypt(1, &mut packet);
            assert_eq!(hex::encode(packet), wire);

            keys.header.remote.decrypt(1, &mut packet);
            assert_eq!(&packet[..4], &header);
            let mut body = BytesMut::from(&packet[4..]);
            keys.packet
                .remote
                .decrypt(654360564, &header, &mut body)
                .unwrap();
            assert_eq!(&body[..], &[1]);

            let _ = secrets.updated_packet_keys();
            assert_eq!(hex::encode(&*secrets.local), updated);
        }
    }
}
