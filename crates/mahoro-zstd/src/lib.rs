//! Rust Zstandard reader shared by rule files and archives.
//!
//! `Decoder::new` provides the read API used by sevenz-rust2 0.20.2.
//! MRS files use the same frame reader with mihomo's validation timing.

use std::error::Error;
use std::io::{self, BufReader, Read};
use std::marker::PhantomData;

use ruzstd::decoding::errors::FrameDecoderError;
use ruzstd::decoding::{BlockDecodingStrategy, FrameDecoder};

#[cfg(windows)]
pub use zstd_stream::{DEFAULT_COMPRESSION_LEVEL, compression_level_range};

/// Streaming API used by the ZIP build dependency on Windows.
#[cfg(windows)]
pub mod stream {
    /// Streaming Zstandard encoder.
    pub mod write {
        pub use zstd_stream::stream::write::Encoder;
    }
}

const MAGIC: [u8; 4] = [0x28, 0xb5, 0x2f, 0xfd];
const MIN_WINDOW: u64 = 1024;
const SKIPPABLE_MAGIC: std::ops::RangeInclusive<u32> = 0x184d_2a50..=0x184d_2a5f;
// The default Zstandard window accepted by mihomo.
const MAX_WINDOW_SIZE: u64 = 1 << 29;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Format {
    Archive,
    Mrs,
}

/// Streaming Zstandard reader that handles concatenated and skippable frames.
pub struct Decoder<'dict, R> {
    input: R,
    decoder: FrameDecoder,
    format: Format,
    declared_size: Option<u64>,
    frame_bytes_read: u64,
    // Matches the archive dependency's decoder type. No dictionary is installed.
    dictionary: PhantomData<&'dict ()>,
}

impl<R: Read> Decoder<'static, BufReader<R>> {
    /// Reads the Zstandard stream used for a 7z codec.
    pub fn new(input: R) -> io::Result<Self> {
        Ok(Self::with_format(BufReader::new(input), Format::Archive))
    }
}

impl<R: io::BufRead> Decoder<'static, R> {
    /// Decodes an archive entry from its existing buffered reader.
    pub fn with_buffer(input: R) -> io::Result<Self> {
        Ok(Self::with_format(input, Format::Archive))
    }
}

impl<R> Decoder<'_, R> {
    /// Returns the reader, including any unread input it buffered.
    pub fn finish(self) -> R {
        self.input
    }
}

impl<R: Read> Decoder<'static, R> {
    /// Reads a Zstandard stream with a caller-supplied limit on the frame window.
    pub fn with_window_limit(input: R, max_window_size: u64) -> Self {
        let mut reader = Self::with_format(input, Format::Archive);
        reader.decoder.set_max_window_size(max_window_size);
        reader
    }

    /// Reads MRS data with the reference's frame boundary and error behavior.
    pub fn for_mrs(input: R) -> Self {
        Self::with_format(input, Format::Mrs)
    }
}

impl<R: Read> Decoder<'_, R> {
    fn with_format(input: R, format: Format) -> Self {
        let mut decoder = FrameDecoder::new();
        decoder.set_max_window_size(MAX_WINDOW_SIZE);
        Self {
            input,
            decoder,
            format,
            declared_size: None,
            frame_bytes_read: 0,
            dictionary: PhantomData,
        }
    }

    fn next_frame(&mut self) -> io::Result<bool> {
        loop {
            let mut magic = [0; 4];
            match self.input.read_exact(&mut magic[..1]) {
                Ok(()) => {}
                Err(error) if error.kind() == io::ErrorKind::UnexpectedEof => return Ok(false),
                Err(error) => return Err(error),
            }
            self.input.read_exact(&mut magic[1..])?;
            if SKIPPABLE_MAGIC.contains(&u32::from_le_bytes(magic)) {
                let mut size = [0; 4];
                self.input.read_exact(&mut size)?;
                let size = u64::from(u32::from_le_bytes(size));
                if io::copy(&mut self.input.by_ref().take(size), &mut io::sink())? != size {
                    return Err(unexpected_eof());
                }
                continue;
            }
            if magic != MAGIC {
                return Err(invalid_data("invalid input: magic number mismatch"));
            }
            self.read_frame_header()?;
            return Ok(true);
        }
    }

    fn read_frame_header(&mut self) -> io::Result<()> {
        let mut header = [0; 18];
        header[..4].copy_from_slice(&MAGIC);
        self.input.read_exact(&mut header[4..5])?;
        let descriptor = header[4];
        if descriptor & 0x08 != 0 {
            return Err(invalid_data("reserved bit set on frame header"));
        }
        let single = descriptor & 0x20 != 0;
        let dict_len = [0, 1, 2, 4][usize::from(descriptor & 3)];
        let size_len = match descriptor >> 6 {
            0 => usize::from(single),
            flag => 1 << flag,
        };
        let size_offset = 5 + usize::from(!single) + dict_len;
        let header_len = size_offset + size_len;
        self.input.read_exact(&mut header[5..header_len])?;
        let declared_size = (size_len != 0).then(|| {
            let mut size = [0; 8];
            size[..size_len].copy_from_slice(&header[size_offset..header_len]);
            u64::from_le_bytes(size) + if size_len == 2 { 256 } else { 0 }
        });

        if self.format == Format::Mrs
            && single
            && declared_size.is_some_and(|size| size < MIN_WINDOW)
        {
            // mihomo validates small single segments against the minimum Zstandard
            // window. Keep the declared size for validation at the end of the frame.
            header.copy_within(5..5 + dict_len, 6);
            header[4] = descriptor & 0x1f;
            header[5] = 0;
            self.decoder
                .reset(&header[..6 + dict_len])
                .map_err(decoder_error)?;
        } else {
            self.decoder
                .reset(&header[..header_len])
                .map_err(decoder_error)?;
        }
        self.declared_size = declared_size;
        self.frame_bytes_read = 0;
        Ok(())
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

impl<R: Read> Read for Decoder<'_, R> {
    fn read(&mut self, output: &mut [u8]) -> io::Result<usize> {
        if output.is_empty() {
            return Ok(0);
        }

        loop {
            if self.decoder.can_collect() != 0 {
                let len = self.decoder.read(output)?;
                self.frame_bytes_read += len as u64;
                if self.format == Format::Archive
                    && self.decoder.is_finished()
                    && self.decoder.can_collect() == 0
                {
                    self.check_frame_end()?;
                }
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

#[cfg(test)]
mod tests {
    use super::*;

    // Zstandard with a checksum and one raw block containing "archive data".
    const FRAME: &[u8] = b"\x28\xb5\x2f\xfd\x04\x58\x61\0\0archive data\x93\xe4\x6a\xf6";

    #[test]
    fn archive_decoder_concatenates_frames_and_checks_the_final_bytes() -> io::Result<()> {
        let metadata = b"\x50\x2a\x4d\x18\x03\0\0\0tag";
        let mut concatenated = Decoder::new(FRAME.chain(metadata.as_slice()).chain(FRAME))?;
        let mut data = Vec::new();
        concatenated.read_to_end(&mut data)?;
        assert_eq!(data, b"archive dataarchive data");

        let mut damaged = FRAME.to_vec();
        *damaged.last_mut().unwrap() ^= 1;
        let mut decoder = Decoder::new(damaged.as_slice())?;
        let error = decoder
            .read_exact(&mut [0; b"archive data".len()])
            .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidData);
        assert_eq!(error.to_string(), "CRC check failed");
        Ok(())
    }

    #[test]
    fn archive_decoder_returns_the_buffered_reader_at_the_next_entry() -> io::Result<()> {
        let archive = [FRAME, b"next entry"].concat();
        let mut decoder = Decoder::with_buffer(BufReader::new(archive.as_slice()))?;
        let mut data = [0; b"archive data".len()];
        decoder.read_exact(&mut data)?;
        assert_eq!(&data, b"archive data");

        let mut reader = decoder.finish();
        let mut remaining = Vec::new();
        reader.read_to_end(&mut remaining)?;
        assert_eq!(remaining, b"next entry");
        Ok(())
    }

    #[cfg(windows)]
    #[test]
    fn zip_stream_encoder_round_trips_across_a_flush() -> io::Result<()> {
        use io::Write;

        let payload = b"zstd-compressed archive entry".repeat(1024);
        let mut encoder = stream::write::Encoder::new(Vec::new(), DEFAULT_COMPRESSION_LEVEL)?;
        encoder.write_all(&payload[..1024])?;
        encoder.flush()?;
        encoder.write_all(&payload[1024..])?;
        let compressed = encoder.finish()?;
        assert!(compressed.len() < payload.len());

        let mut decoder = Decoder::with_buffer(compressed.as_slice())?;
        let mut decoded = Vec::new();
        decoder.read_to_end(&mut decoded)?;
        assert_eq!(decoded, payload);
        assert!(decoder.finish().is_empty());
        Ok(())
    }
}
