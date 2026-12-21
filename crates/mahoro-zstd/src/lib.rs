//! Rust Zstandard reader shared by rule files and archives.
//!
//! The pull reader and sevenz-rust2's raw stream decoder share a frame
//! context. MRS files use mihomo's validation timing.

use std::error::Error;
use std::io::{self, Read};

use ruzstd::decoding::errors::FrameDecoderError;
use zstd_safe::DCtx;

pub mod stream {
    pub mod raw;
}
pub mod zstd_safe;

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
pub struct Decoder<R> {
    input: R,
    context: DCtx,
    format: Format,
}

impl<R: Read> Decoder<R> {
    /// Reads a Zstandard stream with a caller-supplied limit on the frame window.
    pub fn with_window_limit(input: R, max_window_size: u64) -> Self {
        Self {
            input,
            context: DCtx::new(max_window_size),
            format: Format::Archive,
        }
    }

    /// Reads MRS data with the reference's frame boundary and error behavior.
    pub fn for_mrs(input: R) -> Self {
        Self {
            input,
            context: DCtx::new(MAX_WINDOW_SIZE),
            format: Format::Mrs,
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
            let mut header = [0; 18];
            header[..4].copy_from_slice(&MAGIC);
            self.input.read_exact(&mut header[4..5])?;
            let len = zstd_safe::frame_header_len(header[4])?;
            self.input.read_exact(&mut header[5..len])?;
            self.context.start_frame(&header[..len], self.format)?;
            return Ok(true);
        }
    }
}

impl<R: Read> Read for Decoder<R> {
    fn read(&mut self, output: &mut [u8]) -> io::Result<usize> {
        if output.is_empty() {
            return Ok(0);
        }

        loop {
            if self.context.has_output() {
                let len = self.context.drain(output)?;
                if self.format == Format::Archive && self.context.finished() {
                    self.context.check_frame_end()?;
                }
                return Ok(len);
            }

            if self.context.finished() {
                // Go's io.Reader can return the final bytes and the integrity
                // error together. Its MRS reads accept those bytes when they
                // complete the requested field. Report the error on the next
                // read to preserve that behavior through Rust's Read trait.
                self.context.check_frame_end()?;
                if !self.next_frame()? {
                    return Ok(0);
                }
            }

            self.context.decode_block(&mut self.input)?;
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
    use std::io::BufReader;

    use super::*;
    use stream::raw::{self, InBuffer, Operation, OutBuffer};
    use zstd_safe::DParameter;

    // Zstandard with a checksum and one raw block containing "archive data".
    const FRAME: &[u8] = b"\x28\xb5\x2f\xfd\x04\x58\x61\0\0archive data\x93\xe4\x6a\xf6";

    #[test]
    fn archive_decoder_concatenates_frames_and_checks_the_final_bytes() -> io::Result<()> {
        let metadata = b"\x50\x2a\x4d\x18\x03\0\0\0tag";
        let stream = FRAME.chain(metadata.as_slice()).chain(FRAME);
        let mut concatenated = Decoder::with_window_limit(stream, MAX_WINDOW_SIZE);
        let mut data = Vec::new();
        concatenated.read_to_end(&mut data)?;
        assert_eq!(data, b"archive dataarchive data");

        let mut damaged = FRAME.to_vec();
        *damaged.last_mut().unwrap() ^= 1;
        let mut decoder = Decoder::with_window_limit(damaged.as_slice(), MAX_WINDOW_SIZE);
        let error = decoder
            .read_exact(&mut [0; b"archive data".len()])
            .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidData);
        assert_eq!(error.to_string(), "CRC check failed");
        Ok(())
    }

    #[test]
    fn archive_decoder_leaves_the_buffered_reader_at_the_next_entry() -> io::Result<()> {
        let archive = [FRAME, b"next entry"].concat();
        let mut reader = BufReader::new(archive.as_slice());
        let mut decoder = Decoder::with_window_limit(&mut reader, MAX_WINDOW_SIZE);
        let mut data = [0; b"archive data".len()];
        decoder.read_exact(&mut data)?;
        assert_eq!(&data, b"archive data");

        let mut remaining = Vec::new();
        reader.read_to_end(&mut remaining)?;
        assert_eq!(remaining, b"next entry");
        Ok(())
    }

    #[test]
    fn raw_stream_stops_at_each_frame_even_with_split_blocks_and_checksums() -> io::Result<()> {
        let metadata = b"\x5f\x2a\x4d\x18\x03\0\0\0tag";
        // A single segment containing a raw block and a final RLE block.
        let rle = b"\x28\xb5\x2f\xfd\x20\x05\x10\0\0ab\x1b\0\0c";
        let stream = [FRAME, metadata, rle, FRAME].concat();
        for chunk in [1, 4, 11, stream.len()] {
            let mut decoder = raw::Decoder::new()?;
            let mut cursor = 0;
            for (frame, expected) in [
                (FRAME, b"archive data".as_slice()),
                (metadata, b""),
                (rle, b"abccc"),
                (FRAME, b"archive data"),
            ] {
                let end = cursor + frame.len();
                let mut decoded = Vec::new();
                loop {
                    let mut input =
                        InBuffer::around(&stream[cursor..(cursor + chunk).min(stream.len())]);
                    let mut buf = [0; 2];
                    let mut output = OutBuffer::around(&mut buf);
                    let hint = decoder.run(&mut input, &mut output)?;
                    let n = output.pos();
                    decoded.extend_from_slice(&buf[..n]);
                    cursor += input.pos();
                    assert!(cursor <= end);
                    if hint == 0 {
                        break;
                    }
                    assert!(input.pos() != 0 || n != 0, "decoder stalled");
                }
                assert_eq!(cursor, end);
                assert_eq!(decoded, expected);
            }
        }
        Ok(())
    }

    #[test]
    fn raw_stream_enforces_windows_and_validates_before_frame_completion() -> io::Result<()> {
        let mut decoder = raw::Decoder::new()?;
        decoder.set_parameter(DParameter::WindowLogMax(10))?;
        let mut buf = [0; 12];
        let mut output = OutBuffer::around(&mut buf);
        // The small frame fits. The next frame's 2 MiB window does not.
        let small = b"\x28\xb5\x2f\xfd\x20\x01\x09\0\0a";
        assert_eq!(decoder.run(&mut InBuffer::around(small), &mut output)?, 0);
        let err = decoder
            .run(&mut InBuffer::around(FRAME), &mut output)
            .unwrap_err();
        assert_eq!(err.to_string(), "window size exceeded");

        // The platform limit must not allow a 1 GiB frame window.
        let mut decoder = raw::Decoder::new()?;
        decoder.set_parameter(DParameter::WindowLogMax(30))?;
        let large_window = b"\x28\xb5\x2f\xfd\x00\xa0";
        let err = decoder
            .run(&mut InBuffer::around(large_window), &mut output)
            .unwrap_err();
        assert_eq!(err.to_string(), "window size exceeded");

        let mut corrupt = FRAME.to_vec();
        *corrupt.last_mut().unwrap() ^= 1;
        let wrong_size = b"\x28\xb5\x2f\xfd\x20\x02\x09\0\0a";
        for (input, message) in [
            (corrupt.as_slice(), "CRC check failed"),
            (wrong_size, "frame size does not match size on stream"),
        ] {
            let mut decoder = raw::Decoder::new()?;
            let mut output = OutBuffer::around(&mut buf);
            let err = decoder
                .run(&mut InBuffer::around(input), &mut output)
                .unwrap_err();
            assert_eq!(err.kind(), io::ErrorKind::InvalidData);
            assert_eq!(err.to_string(), message);
        }
        Ok(())
    }
}
