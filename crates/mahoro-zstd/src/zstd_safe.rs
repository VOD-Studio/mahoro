//! Zstandard frame state shared by the read and raw stream interfaces.

use std::io::{self, Read};

use ruzstd::decoding::{BlockDecodingStrategy, FrameDecoder};

use crate::{Format, MAGIC, MAX_WINDOW_SIZE, MIN_WINDOW, decoder_error, invalid_data};

pub(crate) const MAX_BLOCK_SIZE: usize = 128 * 1024;

pub enum DParameter {
    WindowLogMax(u32),
}

pub struct DCtx {
    decoder: FrameDecoder,
    declared_size: Option<u64>,
    frame_bytes_read: u64,
}

pub(crate) fn frame_header_len(descriptor: u8) -> io::Result<usize> {
    if descriptor & 0x08 != 0 {
        return Err(invalid_data("reserved bit set on frame header"));
    }
    let single = descriptor & 0x20 != 0;
    let dict_len = [0, 1, 2, 4][usize::from(descriptor & 3)];
    let size_len = match descriptor >> 6 {
        0 => usize::from(single),
        flag => 1 << flag,
    };
    Ok(5 + usize::from(!single) + dict_len + size_len)
}

impl DCtx {
    /// A maximum-sized block, its header and an optional checksum.
    pub const fn in_size() -> usize {
        MAX_BLOCK_SIZE + 3 + 4
    }

    pub(crate) fn new(max_window_size: u64) -> Self {
        let mut decoder = FrameDecoder::new();
        decoder.set_max_window_size(max_window_size);
        Self {
            decoder,
            declared_size: None,
            frame_bytes_read: 0,
        }
    }

    pub(crate) fn set_parameter(
        &mut self,
        DParameter::WindowLogMax(log): DParameter,
    ) -> io::Result<()> {
        let max_log = if usize::BITS == 64 { 31 } else { 30 };
        let size = match log {
            0 => MAX_WINDOW_SIZE,
            10.. if log <= max_log => 1u64 << log,
            _ => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "invalid window log",
                ));
            }
        };
        // sevenz requests the platform maximum when it enforces its own
        // window limit. It must not relax Mahoro's independent ceiling.
        self.decoder.set_max_window_size(size.min(MAX_WINDOW_SIZE));
        Ok(())
    }

    pub(crate) fn start_frame(&mut self, header: &[u8], format: Format) -> io::Result<()> {
        let descriptor = header[4];
        let single = descriptor & 0x20 != 0;
        let dict_len = [0, 1, 2, 4][usize::from(descriptor & 3)];
        let size_offset = 5 + usize::from(!single) + dict_len;
        let declared_size = (header.len() > size_offset).then(|| {
            let mut size = [0; 8];
            let len = header.len() - size_offset;
            size[..len].copy_from_slice(&header[size_offset..]);
            u64::from_le_bytes(size) + if len == 2 { 256 } else { 0 }
        });

        if format == Format::Mrs && single && declared_size.is_some_and(|size| size < MIN_WINDOW) {
            // mihomo checks small single segments against the minimum window.
            // Keep the original declared size for end-of-frame validation.
            let mut adjusted = [0; 10];
            adjusted[..4].copy_from_slice(&MAGIC);
            adjusted[4] = descriptor & 0x1f;
            adjusted[6..6 + dict_len].copy_from_slice(&header[5..size_offset]);
            self.decoder
                .reset(&adjusted[..6 + dict_len])
                .map_err(decoder_error)?;
        } else {
            self.decoder.reset(header).map_err(decoder_error)?;
        }
        self.declared_size = declared_size;
        self.frame_bytes_read = 0;
        Ok(())
    }

    pub(crate) fn decode_block(&mut self, input: impl Read) -> io::Result<()> {
        self.decoder
            .decode_blocks(input, BlockDecodingStrategy::UptoBlocks(1))
            .map_err(decoder_error)?;
        Ok(())
    }

    pub(crate) fn drain(&mut self, output: &mut [u8]) -> io::Result<usize> {
        let len = self.decoder.read(output)?;
        self.frame_bytes_read += len as u64;
        Ok(len)
    }

    pub(crate) fn has_output(&self) -> bool {
        self.decoder.can_collect() != 0
    }

    pub(crate) fn finished(&self) -> bool {
        self.decoder.is_finished() && !self.has_output()
    }

    pub(crate) fn check_frame_end(&self) -> io::Result<()> {
        if let Some(size) = self.declared_size {
            if self.frame_bytes_read > size {
                return Err(invalid_data("frame size exceeded"));
            }
            if self.frame_bytes_read != size {
                return Err(invalid_data("frame size does not match size on stream"));
            }
        }
        if let Some(expected) = self.decoder.get_checksum_from_data()
            && self.decoder.get_calculated_checksum() != Some(expected)
        {
            return Err(invalid_data("CRC check failed"));
        }
        Ok(())
    }
}
