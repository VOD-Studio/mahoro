//! Streaming Zstandard envelope used by the MRS converter.

use std::hash::Hasher;
use std::io::{self, Write};

use twox_hash::XxHash64;

use super::zstd_block;

const BLOCK_SIZE: usize = 128 * 1024;
pub(super) const MIN_WINDOW_LOG: u32 = 10;
pub(super) const MAGIC: [u8; 4] = [0x28, 0xb5, 0x2f, 0xfd];

/// Buffers the first block so a short frame can advertise the same content size
/// and window as the reference writer. Larger frames are streamed in 128 KiB blocks.
pub(super) struct FrameWriter<W: Write> {
    output: W,
    pending: Vec<u8>,
    stream: Option<StreamFrame>,
    error: Option<io::ErrorKind>,
}

struct StreamFrame {
    encoder: zstd_block::Stream,
    checksum: XxHash64,
    compressed: Vec<u8>,
}

impl<W: Write> FrameWriter<W> {
    pub(super) fn new(output: W) -> Self {
        Self {
            output,
            pending: Vec::new(),
            stream: None,
            error: None,
        }
    }

    fn check_sink(&self) -> io::Result<()> {
        match self.error {
            Some(kind) => Err(io::Error::from(kind)),
            None => Ok(()),
        }
    }

    fn emit_block(&mut self, last: bool) -> io::Result<()> {
        let first = self.stream.is_none();
        let stream = self.stream.get_or_insert_with(|| StreamFrame {
            encoder: zstd_block::Stream::default(),
            checksum: XxHash64::with_seed(0),
            compressed: Vec::new(),
        });
        stream.compressed.clear();
        if first {
            stream.compressed.extend_from_slice(&MAGIC);
            let window = (zstd_block::WINDOW_LOG - MIN_WINDOW_LOG) << 3;
            stream.compressed.extend_from_slice(&[0x04, window as u8]);
        }
        stream.checksum.write(&self.pending);
        stream
            .encoder
            .write(&mut stream.compressed, &self.pending, last);
        if last {
            stream
                .compressed
                .extend_from_slice(&(stream.checksum.finish() as u32).to_le_bytes());
        }
        if let Err(error) = self.output.write_all(&stream.compressed) {
            self.error = Some(error.kind());
            return Err(error);
        }
        self.pending.clear();
        Ok(())
    }

    pub(super) fn finish(mut self) -> io::Result<()> {
        self.check_sink()?;
        if self.stream.is_some() {
            self.emit_block(true)?;
        } else if !self.pending.is_empty() {
            let frame = encode_single_block(&self.pending);
            self.output.write_all(&frame)?;
        }
        Ok(())
    }
}

/// Matches the reference streaming writer when Close encodes its first and only block.
fn encode_single_block(input: &[u8]) -> Vec<u8> {
    let len = input.len();
    debug_assert!(len > 0 && len < BLOCK_SIZE);
    let mut output = Vec::with_capacity(len + 16);
    output.extend_from_slice(&MAGIC);
    match len {
        0..256 => output.extend_from_slice(&[0x04, 0x00]),
        256..=1024 => {
            let window = ((len.ilog2() + 1).max(MIN_WINDOW_LOG) - MIN_WINDOW_LOG) << 3;
            output.extend_from_slice(&[0x44, window as u8]);
            output.extend_from_slice(&((len - 256) as u16).to_le_bytes());
        }
        1025..=65791 => {
            output.push(0x64);
            output.extend_from_slice(&((len - 256) as u16).to_le_bytes());
        }
        _ => {
            output.push(0xa4);
            output.extend_from_slice(&(len as u32).to_le_bytes());
        }
    }
    zstd_block::write_single(&mut output, input);
    output.extend_from_slice(&(XxHash64::oneshot(0, input) as u32).to_le_bytes());
    output
}

impl<W: Write> Write for FrameWriter<W> {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        self.check_sink()?;
        let taken = (BLOCK_SIZE - self.pending.len()).min(data.len());
        self.pending.extend_from_slice(&data[..taken]);
        if self.pending.len() == BLOCK_SIZE {
            self.emit_block(false)?;
        }
        Ok(taken)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.check_sink()?;
        if !self.pending.is_empty() {
            self.emit_block(false)?;
        }
        if let Err(error) = self.output.flush() {
            self.error = Some(error.kind());
            return Err(error);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use std::io::{Read, Write};

    use crate::mrs::frame_reader::FrameReader;

    use super::{BLOCK_SIZE, FrameWriter};

    #[test]
    fn matches_reference_frame_boundaries() -> std::io::Result<()> {
        // Frame headers read from klauspost/compress v1.17.9's streaming writer.
        let cases: &[(usize, &[u8], usize, bool)] = &[
            (79, &[0x04, 0x00], 1, false),
            (255, &[0x04, 0x00], 1, false),
            (256, &[0x44, 0x00, 0x00, 0x00], 1, false),
            (1023, &[0x44, 0x00, 0xff, 0x02], 1, false),
            (1024, &[0x44, 0x08, 0x00, 0x03], 1, false),
            (1025, &[0x64, 0x01, 0x03], 1, false),
            (65791, &[0x64, 0xff, 0xff], 1, false),
            (65792, &[0xa4, 0x00, 0x01, 0x01, 0x00], 1, false),
            (BLOCK_SIZE - 1, &[0xa4, 0xff, 0xff, 0x01, 0x00], 1, false),
            (BLOCK_SIZE, &[0x04, 0x68], 2, true),
            (BLOCK_SIZE + 1, &[0x04, 0x68], 2, false),
            (2 * BLOCK_SIZE, &[0x04, 0x68], 3, true),
        ];

        for &(size, header, expected_blocks, empty_last_block) in cases {
            let payload = vec![b'X'; size];
            let mut compressed = Vec::new();
            let mut writer = FrameWriter::new(&mut compressed);
            for chunk in payload.chunks(4097) {
                writer.write_all(chunk)?;
            }
            writer.finish()?;
            assert_eq!(&compressed[..4], &[0x28, 0xb5, 0x2f, 0xfd]);
            assert_eq!(
                &compressed[4..4 + header.len()],
                header,
                "input size {size}"
            );
            let mut decoded = Vec::new();
            FrameReader::new(&compressed).read_to_end(&mut decoded)?;
            assert_eq!(decoded, payload);
            let mut position = 4 + header.len();
            let mut blocks = 0;
            loop {
                let block = u32::from_le_bytes([
                    compressed[position],
                    compressed[position + 1],
                    compressed[position + 2],
                    0,
                ]);
                let block_type = (block >> 1) & 3;
                let block_size = (block >> 3) as usize;
                position += 3 + if block_type == 1 { 1 } else { block_size };
                blocks += 1;
                if block & 1 != 0 {
                    assert_eq!(block == 1, empty_last_block, "input size {size}");
                    break;
                }
            }
            assert_eq!(blocks, expected_blocks, "input size {size}");
            assert_eq!(position + 4, compressed.len(), "four-byte frame checksum");
        }
        Ok(())
    }
}
