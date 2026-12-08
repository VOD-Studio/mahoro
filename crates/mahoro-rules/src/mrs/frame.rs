//! Streaming Zstandard envelope used by the MRS converter.

use std::io::{self, Write};

use twox_hash::XxHash64;
use zstd::stream::write::Encoder;

use super::zstd_block;

pub(super) const BLOCK_SIZE: usize = 128 * 1024;
const MIN_WINDOW_LOG: u32 = 10;
const STREAM_WINDOW_LOG: u32 = 23;

/// Buffers the first block so a short frame can advertise the same content size
/// and window as the reference writer. Larger frames are streamed in 128 KiB blocks.
pub(super) struct FrameWriter<W: Write> {
    output: Option<W>,
    encoder: Option<Encoder<'static, W>>,
    first_block: Vec<u8>,
    block_len: usize,
}

impl<W: Write> FrameWriter<W> {
    pub(super) fn new(output: W) -> Self {
        Self {
            output: Some(output),
            encoder: None,
            first_block: Vec::new(),
            block_len: 0,
        }
    }

    fn output(&mut self) -> io::Result<W> {
        self.output
            .take()
            .ok_or_else(|| io::Error::other("MRS frame writer is unavailable"))
    }

    fn start_stream(&mut self) -> io::Result<()> {
        let mut encoder = Encoder::new(self.output()?, 3)?;
        encoder.include_checksum(true)?;
        encoder.window_log(STREAM_WINDOW_LOG)?;
        encoder.include_contentsize(false)?;
        encoder.write_all(&self.first_block)?;
        encoder.flush()?;
        self.first_block = Vec::new();
        self.encoder = Some(encoder);
        Ok(())
    }

    pub(super) fn finish(mut self) -> io::Result<()> {
        if let Some(encoder) = self.encoder.take() {
            encoder.finish()?;
        } else if !self.first_block.is_empty() {
            let frame = encode_single_block(&self.first_block);
            self.output()?.write_all(&frame)?;
        }
        Ok(())
    }
}

/// Matches the reference streaming writer when Close encodes its first and only block.
pub(super) fn encode_single_block(input: &[u8]) -> Vec<u8> {
    let mut output = Vec::with_capacity(input.len() + 16);
    if input.is_empty() {
        return output;
    }
    let len = input.len();
    debug_assert!(len < BLOCK_SIZE);
    output.extend_from_slice(&[0x28, 0xb5, 0x2f, 0xfd]);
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
    zstd_block::write(&mut output, input);
    output.extend_from_slice(&(XxHash64::oneshot(0, input) as u32).to_le_bytes());
    output
}

impl<W: Write> Write for FrameWriter<W> {
    fn write(&mut self, mut data: &[u8]) -> io::Result<usize> {
        let len = data.len();
        if self.encoder.is_none() {
            let needed = BLOCK_SIZE - self.first_block.len();
            let take = needed.min(len);
            self.first_block.extend_from_slice(&data[..take]);
            if take < needed {
                return Ok(len);
            }
            data = &data[take..];
            self.start_stream()?;
        }

        let encoder = self
            .encoder
            .as_mut()
            .ok_or_else(|| io::Error::other("MRS encoder is unavailable"))?;
        while !data.is_empty() {
            let take = (BLOCK_SIZE - self.block_len).min(data.len());
            encoder.write_all(&data[..take])?;
            self.block_len += take;
            data = &data[take..];
            if self.block_len == BLOCK_SIZE {
                encoder.flush()?;
                self.block_len = 0;
            }
        }
        Ok(len)
    }

    fn flush(&mut self) -> io::Result<()> {
        if self.encoder.is_none() && !self.first_block.is_empty() {
            return self.start_stream();
        }
        if let Some(encoder) = self.encoder.as_mut() {
            encoder.flush()?;
            self.block_len = 0;
            Ok(())
        } else if let Some(output) = self.output.as_mut() {
            output.flush()
        } else {
            Err(io::Error::other("MRS frame writer is unavailable"))
        }
    }
}

#[cfg(test)]
mod tests {
    use std::io::Write;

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
            assert_eq!(zstd::stream::decode_all(&*compressed)?, payload);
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
