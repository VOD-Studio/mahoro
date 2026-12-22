use std::io::Write;

use flate2::Compression;
use flate2::write::{GzEncoder, ZlibEncoder};

pub(super) fn gzip_bytes(data: &[u8]) -> Vec<u8> {
    let mut enc = GzEncoder::new(Vec::new(), Compression::default());
    enc.write_all(data).unwrap();
    enc.finish().unwrap()
}

pub(super) fn zlib_bytes(data: &[u8]) -> Vec<u8> {
    let mut enc = ZlibEncoder::new(Vec::new(), Compression::default());
    enc.write_all(data).unwrap();
    enc.finish().unwrap()
}

pub(super) fn brotli_bytes(data: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    {
        let mut writer = brotli::CompressorWriter::new(&mut out, 4096, 5, 22);
        writer.write_all(data).unwrap();
    }
    out
}

pub(super) fn zstd_raw_frame(data: &[u8]) -> Vec<u8> {
    assert!(data.len() <= 255);
    let mut frame = Vec::with_capacity(9 + data.len());
    frame.extend_from_slice(&[0x28, 0xb5, 0x2f, 0xfd, 0x20, data.len() as u8]);
    let header: u32 = 1 | ((data.len() as u32) << 3);
    frame.extend_from_slice(&header.to_le_bytes()[..3]);
    frame.extend_from_slice(data);
    frame
}

pub(super) fn zstd_rle_bomb_frame(byte: u8, repeat: usize) -> Vec<u8> {
    let mut frame = Vec::new();
    frame.extend_from_slice(&[0x28, 0xb5, 0x2f, 0xfd, 0xA0]);
    frame.extend_from_slice(&(repeat as u32).to_le_bytes());
    let header: u32 = 1 | (1 << 1) | ((repeat as u32) << 3);
    frame.extend_from_slice(&header.to_le_bytes()[..3]);
    frame.push(byte);
    frame
}
