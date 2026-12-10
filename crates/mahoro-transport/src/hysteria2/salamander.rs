use blake2::{Blake2b256, Digest};

pub(crate) const SALT_LEN: usize = 8;

pub(crate) struct Salamander(Blake2b256);

impl Salamander {
    pub(crate) fn new(password: &[u8]) -> Self {
        Self(Blake2b256::new_with_prefix(password))
    }

    pub(crate) fn encode(&self, payload: &[u8], output: &mut [u8]) {
        output[SALT_LEN..].copy_from_slice(payload);
        self.encode_in_place(output);
    }

    pub(crate) fn encode_in_place(&self, output: &mut [u8]) {
        let (salt, body) = output.split_at_mut(SALT_LEN);
        rand::fill(salt);
        self.apply(salt, body);
    }

    pub(crate) fn decode_in_place<'a>(&self, packet: &'a mut [u8]) -> &'a [u8] {
        // sing-quic passes packets without a body through to the QUIC parser.
        if packet.len() <= SALT_LEN {
            return packet;
        }
        let (salt, body) = packet.split_at_mut(SALT_LEN);
        self.apply(salt, body);
        body
    }

    fn apply(&self, salt: &[u8], body: &mut [u8]) {
        let mask = self.0.clone().chain_update(salt).finalize();
        for (byte, mask) in body.iter_mut().zip(mask.iter().cycle()) {
            *byte ^= mask;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decodes_pinned_go_vector_across_mask_boundaries() {
        let codec = Salamander::new(b"\0fixture\xff");
        let mut wire = hex::decode(concat!(
            "0001020304050607e97a602a28ef4a59b441bedd7e445aa1d20066aaa608deb1",
            "61a68626ea3ac7fbc95a400a08cf6a7994619efd5e647a81f220468a8628fe9",
            "14186a606ca1ae7dba9",
        ))
        .unwrap();
        let payload: Vec<_> = (0..65).collect();
        assert_eq!(codec.decode_in_place(&mut wire), payload);
        codec.encode(&payload, &mut wire);
        assert_eq!(codec.decode_in_place(&mut wire), payload);
        assert_eq!(codec.decode_in_place(&mut [2; SALT_LEN]), &[2; SALT_LEN]);
    }
}
