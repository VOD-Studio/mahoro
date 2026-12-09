use sha2::{Digest, Sha256};

pub const XPLUS_SALT_LEN: usize = 16;

/// Hysteria 1 XPlus packet obfuscation.
#[derive(Clone)]
pub struct XPlus(Sha256);

impl XPlus {
    #[must_use]
    pub fn new(key: &[u8]) -> Self {
        Self(Sha256::new_with_prefix(key))
    }

    /// Write a randomly salted packet to `output`.
    pub fn encode(&self, payload: &[u8], output: &mut [u8]) -> Option<usize> {
        let wire_len = payload.len().checked_add(XPLUS_SALT_LEN)?;
        let packet = output.get_mut(..wire_len)?;
        let (salt, body) = packet.split_at_mut(XPLUS_SALT_LEN);
        rand::fill(salt);
        body.copy_from_slice(payload);
        self.apply(salt, body);
        Some(wire_len)
    }

    /// Remove XPlus obfuscation in place and return the slice after the salt.
    pub fn decode_in_place<'a>(&self, packet: &'a mut [u8]) -> Option<&'a mut [u8]> {
        if packet.len() <= XPLUS_SALT_LEN {
            return None;
        }
        let (salt, body) = packet.split_at_mut(XPLUS_SALT_LEN);
        self.apply(salt, body);
        Some(body)
    }

    fn apply(&self, salt: &[u8], body: &mut [u8]) {
        let mask = self.0.clone().chain_update(salt).finalize();
        for (byte, mask) in body.iter_mut().zip(mask.iter().cycle()) {
            *byte ^= mask;
        }
    }
}

/// The pass-through obfuscator used when a framed transport has no XPlus key.
pub struct Dummy;

impl Dummy {
    pub fn encode(payload: &[u8], output: &mut [u8]) -> usize {
        let len = payload.len().min(output.len());
        output[..len].copy_from_slice(&payload[..len]);
        len
    }

    pub fn decode(packet: &[u8], output: &mut [u8]) -> Option<usize> {
        output.get_mut(..packet.len())?.copy_from_slice(packet);
        Some(packet.len())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn packet_encoding_round_trips_across_multiple_mask_cycles() {
        let codec = XPlus::new(b"\0fixture\xff");
        let payload: Vec<_> = (0..97).collect();
        let mut output = vec![0; payload.len() + XPLUS_SALT_LEN + 1];
        let len = codec.encode(&payload, &mut output).unwrap();
        assert_eq!(len, payload.len() + XPLUS_SALT_LEN);
        assert_eq!(output[len], 0);
        assert_eq!(codec.decode_in_place(&mut output[..len]).unwrap(), payload);
        assert_eq!(codec.encode(&payload, &mut output[..len - 1]), None);
        assert_eq!(codec.encode(&[], &mut output), Some(XPLUS_SALT_LEN));
        assert!(
            codec
                .decode_in_place(&mut output[..XPLUS_SALT_LEN])
                .is_none()
        );
        assert!(
            codec
                .decode_in_place(&mut output[..XPLUS_SALT_LEN - 1])
                .is_none()
        );
    }

    #[test]
    fn dummy_matches_reference_buffer_boundaries() {
        let mut output = [0; 3];
        assert_eq!(Dummy::encode(b"four", &mut output), 3);
        assert_eq!(&output, b"fou");
        assert_eq!(Dummy::decode(b"four", &mut output), None);
        assert_eq!(Dummy::decode(b"ok", &mut output), Some(2));
        assert_eq!(&output[..2], b"ok");
        assert_eq!(Dummy::decode(b"", &mut []), Some(0));
    }
}
