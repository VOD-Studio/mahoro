//! Reader for the concatenated Zstandard frames used by MRSv1.

use std::error::Error;
use std::io::{self, Read};

use ruzstd::decoding::errors::{FrameDecoderError, ReadFrameHeaderError};
use ruzstd::decoding::{BlockDecodingStrategy, FrameDecoder};

use super::frame::{MAGIC, MIN_WINDOW_LOG};

// The default Zstandard window accepted by mihomo.
const MAX_WINDOW_SIZE: u64 = 1 << 29;

pub(super) struct FrameReader<'a> {
    input: &'a [u8],
    decoder: FrameDecoder,
    declared_size: Option<u64>,
    frame_bytes_read: u64,
}

impl<'a> FrameReader<'a> {
    pub(super) fn new(input: &'a [u8]) -> Self {
        let mut decoder = FrameDecoder::new();
        decoder.set_max_window_size(MAX_WINDOW_SIZE);
        Self {
            input,
            decoder,
            declared_size: None,
            frame_bytes_read: 0,
        }
    }

    fn next_frame(&mut self) -> io::Result<bool> {
        while !self.input.is_empty() {
            let descriptor = self.input.get(MAGIC.len()).copied().unwrap_or(0);
            if self.input.starts_with(&MAGIC) {
                if descriptor & 0x08 != 0 {
                    return Err(invalid_data("reserved bit set on frame header"));
                }
                if self.start_small_segment(descriptor)? {
                    return Ok(true);
                }
            }

            match self.decoder.reset(&mut self.input) {
                Ok(()) => {
                    // A content size is present when its flag is nonzero
                    // or when the frame uses the single-segment format.
                    self.declared_size =
                        (descriptor & 0xe0 != 0).then(|| self.decoder.content_size());
                    self.frame_bytes_read = 0;
                    return Ok(true);
                }
                Err(FrameDecoderError::ReadFrameHeaderError(ReadFrameHeaderError::SkipFrame {
                    length,
                    ..
                })) => {
                    self.input = self
                        .input
                        .get(length as usize..)
                        .ok_or_else(unexpected_eof)?;
                }
                Err(error) => return Err(decoder_error(error)),
            }
        }
        Ok(false)
    }

    fn start_small_segment(&mut self, descriptor: u8) -> io::Result<bool> {
        if descriptor & 0x20 == 0 {
            return Ok(false);
        }
        let dict_size = [0, 1, 2, 4][usize::from(descriptor & 3)];
        let size_len = 1 << (descriptor >> 6);
        let size_offset = 5 + dict_size;
        let header_len = size_offset + size_len;
        let size_bytes = self
            .input
            .get(size_offset..header_len)
            .ok_or_else(unexpected_eof)?;
        let mut size = [0; 8];
        size[..size_len].copy_from_slice(size_bytes);
        let declared_size = u64::from_le_bytes(size);
        let declared_size = if size_len == 2 {
            declared_size + 256
        } else {
            declared_size
        };
        if declared_size >= (1 << MIN_WINDOW_LOG) {
            return Ok(false);
        }

        // mihomo applies the minimum Zstandard window to small single segments.
        // Give the block decoder that window while retaining the wire size for validation.
        let mut header = [0; 10];
        header[..4].copy_from_slice(&MAGIC);
        header[4] = descriptor & 0x1f;
        header[6..6 + dict_size].copy_from_slice(&self.input[5..size_offset]);
        self.decoder
            .reset(&header[..6 + dict_size])
            .map_err(decoder_error)?;
        self.input = &self.input[header_len..];
        self.declared_size = Some(declared_size);
        self.frame_bytes_read = 0;
        Ok(true)
    }

    fn check_frame_end(&self) -> io::Result<()> {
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

impl Read for FrameReader<'_> {
    fn read(&mut self, output: &mut [u8]) -> io::Result<usize> {
        if output.is_empty() {
            return Ok(0);
        }

        loop {
            if self.decoder.can_collect() != 0 {
                let len = self.decoder.read(output)?;
                self.frame_bytes_read += len as u64;
                return Ok(len);
            }

            if self.decoder.is_finished() {
                // Go's io.Reader can return the final bytes and the integrity
                // error together. Its MRS reads accept those bytes when they
                // complete the requested field. Report the error on the next
                // read to preserve that behavior through Rust's Read trait.
                self.check_frame_end()?;
                if !self.next_frame()? {
                    return Ok(0);
                }
            }

            self.decoder
                .decode_blocks(&mut self.input, BlockDecodingStrategy::UptoBlocks(1))
                .map_err(decoder_error)?;
        }
    }
}

fn unexpected_eof() -> io::Error {
    io::Error::new(io::ErrorKind::UnexpectedEof, "unexpected EOF")
}

fn invalid_data(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

fn decoder_error(error: FrameDecoderError) -> io::Error {
    match &error {
        FrameDecoderError::ReadFrameHeaderError(ReadFrameHeaderError::BadMagicNumber(_)) => {
            return invalid_data("invalid input: magic number mismatch");
        }
        FrameDecoderError::WindowSizeTooBig { .. } => {
            return invalid_data("window size exceeded");
        }
        FrameDecoderError::DictNotProvided { .. } => {
            return invalid_data("unknown dictionary");
        }
        _ => {}
    }

    let mut source = error.source();
    while let Some(cause) = source {
        if cause
            .downcast_ref::<io::Error>()
            .is_some_and(|error| error.kind() == io::ErrorKind::UnexpectedEof)
        {
            return unexpected_eof();
        }
        source = cause.source();
    }
    io::Error::new(io::ErrorKind::InvalidData, error)
}
