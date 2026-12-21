//! The zstd 0.14 raw stream operations used by sevenz-rust2.

use std::io;
use std::marker::PhantomData;

use crate::zstd_safe::{DCtx, DParameter, MAX_BLOCK_SIZE, frame_header_len};
use crate::{Format, MAGIC, MAX_WINDOW_SIZE, SKIPPABLE_MAGIC, invalid_data};

pub struct InBuffer<'a> {
    src: &'a [u8],
    pos: usize,
}

impl<'a> InBuffer<'a> {
    pub fn around(src: &'a [u8]) -> Self {
        Self { src, pos: 0 }
    }

    pub fn pos(&self) -> usize {
        self.pos
    }

    // Borrow contiguous units in place. Only a unit split across calls needs
    // storage; its partial bytes must be consumed to let the caller refill.
    fn unit<'b>(
        &mut self,
        partial: &'b mut Vec<u8>,
        prefix: usize,
        length: impl FnOnce(&[u8]) -> io::Result<usize>,
    ) -> io::Result<Option<&'b [u8]>>
    where
        'a: 'b,
    {
        let src = &self.src[self.pos..];
        if partial.is_empty() && src.len() >= prefix {
            let len = length(src)?;
            if let Some(unit) = src.get(..len) {
                self.pos += len;
                return Ok(Some(unit));
            }
            partial.extend_from_slice(src);
            self.pos = self.src.len();
            return Ok(None);
        }
        self.fill(partial, prefix);
        if partial.len() < prefix {
            return Ok(None);
        }
        let len = length(partial)?;
        self.fill(partial, len);
        Ok(partial.get(..len))
    }

    fn fill(&mut self, partial: &mut Vec<u8>, len: usize) {
        let count = len
            .saturating_sub(partial.len())
            .min(self.src.len() - self.pos);
        partial.extend_from_slice(&self.src[self.pos..self.pos + count]);
        self.pos += count;
    }
}

pub struct OutBuffer<'a> {
    dst: &'a mut [u8],
    pos: usize,
}

impl<'a> OutBuffer<'a> {
    pub fn around(dst: &'a mut [u8]) -> Self {
        Self { dst, pos: 0 }
    }

    pub fn pos(&self) -> usize {
        self.pos
    }
}

pub trait Operation {
    /// Returns zero only after one frame has been verified and drained.
    fn run(&mut self, input: &mut InBuffer<'_>, output: &mut OutBuffer<'_>) -> io::Result<usize>;
}

#[derive(Clone, Copy)]
enum Stage {
    Header,
    Block { checksum: bool },
    Skip(usize),
}

pub struct Decoder<'dict> {
    context: DCtx,
    stage: Stage,
    partial: Vec<u8>,
    // sevenz-rust2 names the dictionary lifetime in the raw decoder type.
    dictionary: PhantomData<&'dict ()>,
}

impl Decoder<'static> {
    pub fn new() -> io::Result<Self> {
        Ok(Self {
            context: DCtx::new(MAX_WINDOW_SIZE),
            stage: Stage::Header,
            partial: Vec::new(),
            dictionary: PhantomData,
        })
    }
}

impl Decoder<'_> {
    pub fn set_parameter(&mut self, parameter: DParameter) -> io::Result<()> {
        if !matches!(self.stage, Stage::Header) || !self.partial.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "frame in progress",
            ));
        }
        self.context.set_parameter(parameter)
    }
}

impl Operation for Decoder<'_> {
    fn run(&mut self, input: &mut InBuffer<'_>, output: &mut OutBuffer<'_>) -> io::Result<usize> {
        loop {
            match self.stage {
                Stage::Header => {
                    let Some(header) = input.unit(&mut self.partial, 5, header_len)? else {
                        return Ok(1);
                    };
                    if header[..4] == MAGIC {
                        self.context.start_frame(header, Format::Archive)?;
                        self.stage = Stage::Block {
                            checksum: header[4] & 4 != 0,
                        };
                    } else {
                        let size = u32::from_le_bytes(header[4..].try_into().unwrap());
                        self.stage = Stage::Skip(size as usize);
                    }
                }
                Stage::Skip(remaining) => {
                    let n = remaining.min(input.src.len() - input.pos);
                    input.pos += n;
                    self.stage = if n == remaining {
                        Stage::Header
                    } else {
                        Stage::Skip(remaining - n)
                    };
                    return Ok(remaining - n);
                }
                Stage::Block { checksum } => {
                    let has_output = self.context.has_output();
                    if has_output {
                        output.pos += self.context.drain(&mut output.dst[output.pos..])?;
                    }
                    if self.context.finished() {
                        self.context.check_frame_end()?;
                        self.stage = Stage::Header;
                        return Ok(0);
                    }
                    if has_output {
                        return Ok(1);
                    }
                    let Some(block) =
                        input.unit(&mut self.partial, 3, |h| block_len(h, checksum))?
                    else {
                        return Ok(1);
                    };
                    self.context.decode_block(block)?;
                }
            }
            self.partial.clear();
        }
    }
}

fn header_len(head: &[u8]) -> io::Result<usize> {
    if head[..4] == MAGIC {
        frame_header_len(head[4])
    } else if SKIPPABLE_MAGIC.contains(&u32::from_le_bytes(head[..4].try_into().unwrap())) {
        Ok(8)
    } else {
        Err(invalid_data("invalid input: magic number mismatch"))
    }
}

// ruzstd's decode_blocks consumes a complete block and, for the last block,
// its checksum. An RLE block encodes its entire decoded size in one byte.
fn block_len(head: &[u8], checksum: bool) -> io::Result<usize> {
    let header = u32::from_le_bytes([head[0], head[1], head[2], 0]);
    let size = (header >> 3) as usize;
    if size > MAX_BLOCK_SIZE {
        return Err(invalid_data("block size exceeded"));
    }
    let payload = match (header >> 1) & 3 {
        1 => 1,
        3 => return Err(invalid_data("reserved block type")),
        _ => size,
    };
    Ok(3 + payload + if checksum && header & 1 != 0 { 4 } else { 0 })
}
