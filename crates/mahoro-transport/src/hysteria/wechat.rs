use std::sync::atomic::{AtomicU32, Ordering};

pub(super) const HEADER_LEN: usize = 13;

pub(super) struct Sequence(AtomicU32);

impl Sequence {
    pub(super) fn new() -> Self {
        Self(AtomicU32::new(u32::from(rand::random::<u16>())))
    }

    pub(super) fn header(&self) -> [u8; HEADER_LEN] {
        let mut header = [
            0xa1, 0x08, 0, 0, 0, 0, 0, 0x10, 0x11, 0x18, 0x30, 0x22, 0x30,
        ];
        header[2..6].copy_from_slice(&self.0.fetch_add(1, Ordering::Relaxed).to_be_bytes());
        header
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn header_uses_big_endian_wrapping_sequence() {
        let sequence = Sequence(AtomicU32::new(u32::MAX - 1));
        assert_eq!(
            sequence.header(),
            hex::decode("a108fffffffe00101118302230")
                .unwrap()
                .as_slice()
        );
        assert_eq!(&sequence.header()[2..6], &[255; 4]);
        assert_eq!(&sequence.header()[2..6], &[0; 4]);
    }
}
