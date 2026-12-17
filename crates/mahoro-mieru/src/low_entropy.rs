//! Mieru's optional low-entropy encoding of ciphertext, excluding its AEAD tag.
//! The authenticated metadata carries the mode, rotation and a fresh half-mask.

use std::io;

use crate::tcp_metadata::METADATA_LEN;

const MAX_PDU: usize = 32 * 1024;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Encoding {
    mode: u8,
    rotation: u8,
    mask: u32,
}

impl Encoding {
    /// The wire mode is in 1..=4, representing 4..=7 data bytes per 8-byte chunk.
    pub fn new(mode: u8, rotation: u8, mask: u32) -> io::Result<Self> {
        if !(1..=4).contains(&mode)
            || mask.count_ones() != 4 * (3 + u32::from(mode))
            || (rotation > 15 && !rotation.is_multiple_of(16))
        {
            return Err(invalid());
        }
        Ok(Self {
            mode,
            rotation,
            mask,
        })
    }

    fn width(self) -> usize {
        3 + usize::from(self.mode)
    }

    pub fn wire_len(self, source: usize) -> io::Result<u16> {
        if source > MAX_PDU {
            return Err(invalid());
        }
        u16::try_from(source.div_ceil(self.width()) * 8).map_err(|_| invalid())
    }

    /// Converts an ordinary data header in-place before encryption.
    pub fn apply(self, header: &mut [u8; METADATA_LEN]) -> io::Result<()> {
        if !matches!(header[0], 6 | 7) {
            return Err(invalid());
        }
        let source = u16::from_be_bytes([header[22], header[23]]);
        let wire = self.wire_len(usize::from(source))?;
        header[0] += 4;
        header[1] = self.mode;
        header[22..24].copy_from_slice(&wire.to_be_bytes());
        header[25..29].copy_from_slice(&self.mask.to_be_bytes());
        header[29..31].copy_from_slice(&source.to_be_bytes());
        header[31] = self.rotation;
        Ok(())
    }

    /// Restores the ordinary data header, validating the advertised wire length.
    pub fn extract(header: &mut [u8; METADATA_LEN]) -> io::Result<Option<Self>> {
        if !matches!(header[0], 10 | 11) {
            return Ok(None);
        }
        let mask = u32::from_be_bytes([header[25], header[26], header[27], header[28]]);
        let encoding = Self::new(header[1], header[31], mask)?;
        let source = u16::from_be_bytes([header[29], header[30]]);
        if encoding.wire_len(usize::from(source))? != u16::from_be_bytes([header[22], header[23]]) {
            return Err(invalid());
        }
        header[0] -= 4;
        header[1] = 0;
        header[22..24].copy_from_slice(&source.to_be_bytes());
        header[25..].fill(0);
        Ok(Some(encoding))
    }

    fn chunk_mask(self, index: usize) -> u64 {
        let bits = (u64::from(self.mask) << 32) | u64::from(self.mask);
        let index = (index % 64) as u32;
        if self.rotation < 16 {
            bits.rotate_right(index * u32::from(self.rotation))
        } else {
            bits.rotate_left(index * u32::from(self.rotation / 16))
        }
    }

    /// Appends the encoded ciphertext body. All unused positions share one polarity.
    pub fn encode(self, body: &[u8], padding: bool, output: &mut Vec<u8>) -> io::Result<()> {
        output.reserve(usize::from(self.wire_len(body.len())?));
        for (index, bytes) in body.chunks(self.width()).enumerate() {
            let mut mask = self.chunk_mask(index);
            let mut chunk = if padding { u64::MAX } else { 0 };
            for &byte in bytes.iter().rev() {
                for bit in 0..8 {
                    let position = mask & mask.wrapping_neg();
                    if byte & (1 << bit) == 0 {
                        chunk &= !position;
                    } else {
                        chunk |= position;
                    }
                    mask &= mask - 1;
                }
            }
            output.extend_from_slice(&chunk.to_be_bytes());
        }
        Ok(())
    }

    pub fn decode(self, wire: &[u8], source: usize) -> io::Result<Vec<u8>> {
        if wire.len() != usize::from(self.wire_len(source)?) {
            return Err(invalid());
        }
        let mut output = vec![0; source];
        let mut polarity = None;
        for (index, (input, bytes)) in wire
            .as_chunks::<8>()
            .0
            .iter()
            .zip(output.chunks_mut(self.width()))
            .enumerate()
        {
            let chunk = u64::from_be_bytes(*input);
            let mut mask = self.chunk_mask(index);
            let mut padding = u64::MAX;
            for byte in bytes.iter_mut().rev() {
                for bit in 0..8 {
                    let position = mask & mask.wrapping_neg();
                    *byte |= u8::from(chunk & position != 0) << bit;
                    padding ^= position;
                    mask &= mask - 1;
                }
            }
            let expected = if *polarity.get_or_insert(chunk & padding != 0) {
                padding
            } else {
                0
            };
            if chunk & padding != expected {
                return Err(invalid());
            }
        }
        Ok(output)
    }
}

fn invalid() -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidData,
        "invalid Mieru low entropy encoding",
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(input: &str) -> Vec<u8> {
        (0..input.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&input[i..i + 2], 16).unwrap())
            .collect()
    }

    #[test]
    fn matches_pinned_go_masks_rotations_and_both_padding_polarities() {
        let vectors = include_str!("../go-low-entropy.txt");
        assert_eq!(vectors.lines().count(), 56);
        for line in vectors.lines() {
            let fields: Vec<_> = line.split_ascii_whitespace().collect();
            let encoding = Encoding::new(
                fields[0].parse().unwrap(),
                fields[1].parse().unwrap(),
                u32::from_str_radix(fields[3], 16).unwrap(),
            )
            .unwrap();
            let data = hex(fields[4]);
            let reference = hex(fields[5]);
            let mut wire = Vec::new();
            encoding.encode(&data, fields[2] == "1", &mut wire).unwrap();
            assert_eq!(wire, reference);
            assert_eq!(encoding.decode(&reference, data.len()).unwrap(), data);
        }
    }

    #[test]
    fn rejects_invalid_lengths_masks_and_mixed_padding() {
        let encoding = Encoding::new(1, 0, 0x0000ffff).unwrap();
        assert!(Encoding::new(1, 0, 0).is_err());
        assert!(Encoding::new(4, 17, 0x0fffffff).is_err());
        assert!(encoding.wire_len(32768).is_err());
        assert_eq!(encoding.wire_len(32764).unwrap(), 65528);
        let mut wire = vec![];
        encoding.encode(&[6; 5], true, &mut wire).unwrap();
        wire[0] ^= 0x80;
        assert!(encoding.decode(&wire, 5).is_err());
        wire[0] ^= 0x80;
        wire[14] ^= 1; // Last partial chunk has just one data byte.
        assert!(encoding.decode(&wire, 5).is_err());
        assert!(encoding.decode(&wire, 4).is_err());
        let mut header = [0; METADATA_LEN];
        header[0] = 6;
        header[23] = 5;
        let ordinary = header;
        encoding.apply(&mut header).unwrap();
        assert_eq!(header[0], 10);
        assert_eq!(header[23], 16);
        let mut bad = header;
        bad[23] += 1;
        assert!(Encoding::extract(&mut bad).is_err());
        assert_eq!(Encoding::extract(&mut header).unwrap(), Some(encoding));
        assert_eq!(header, ordinary);
    }
}
