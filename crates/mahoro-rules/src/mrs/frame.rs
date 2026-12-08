//! Streaming Zstandard envelope used by the MRS converter.

use std::io::{self, Write};

use zstd::stream::write::Encoder;

const BLOCK_SIZE: usize = 128 * 1024;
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
        let mut encoder = Self::encoder(self.output()?, STREAM_WINDOW_LOG, None)?;
        encoder.write_all(&self.first_block)?;
        encoder.flush()?;
        self.first_block = Vec::new();
        self.encoder = Some(encoder);
        Ok(())
    }

    fn encoder(output: W, window_log: u32, size: Option<u64>) -> io::Result<Encoder<'static, W>> {
        let mut encoder = Encoder::new(output, 3)?;
        encoder.include_checksum(true)?;
        encoder.window_log(window_log)?;
        encoder.include_contentsize(size.is_some())?;
        encoder.set_pledged_src_size(size)?;
        Ok(encoder)
    }

    pub(super) fn finish(mut self) -> io::Result<()> {
        if let Some(encoder) = self.encoder.take() {
            encoder.finish()?;
        } else if !self.first_block.is_empty() {
            let len = self.first_block.len();
            let window_log = (len.ilog2() + 1).max(MIN_WINDOW_LOG);
            if (256..=(1 << MIN_WINDOW_LOG)).contains(&len) {
                // libzstd selects a single segment whenever a pledged size fits
                // inside the window. The reference includes both fields here.
                let mut encoder = FrameWriter::<Vec<u8>>::encoder(Vec::new(), window_log, None)?;
                encoder.write_all(&self.first_block)?;
                let frame = encoder.finish()?;
                const HEADER_LEN: usize = 6;
                let body = frame.get(HEADER_LEN..).ok_or_else(|| {
                    io::Error::new(io::ErrorKind::InvalidData, "missing Zstandard frame body")
                })?;
                let mut output = self.output()?;
                let window = ((window_log - MIN_WINDOW_LOG) << 3) as u8;
                let size = ((len - 256) as u16).to_le_bytes();
                output.write_all(&[0x28, 0xb5, 0x2f, 0xfd, 0x44, window, size[0], size[1]])?;
                output.write_all(body)?;
            } else {
                let content_size = (len > (1 << MIN_WINDOW_LOG)).then_some(len as u64);
                let mut encoder = Self::encoder(self.output()?, window_log, content_size)?;
                encoder.write_all(&self.first_block)?;
                encoder.finish()?;
            }
        }
        Ok(())
    }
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
