//! In-memory-only Rust peer for the pinned Go UDP header oracle.

use std::io::{self, Read};

use mieru_framing_rs::udp_header::HeaderCodec;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut input = String::new();
    io::stdin().read_to_string(&mut input)?;
    let (minute, hex) = input
        .trim()
        .split_once(' ')
        .ok_or("expected minute and datagram")?;
    let minute = minute.parse()?;
    let datagram: Vec<u8> = hex
        .as_bytes()
        .chunks(2)
        .map(|pair| u8::from_str_radix(std::str::from_utf8(pair)?, 16).map_err(Into::into))
        .collect::<Result<_, Box<dyn std::error::Error>>>()?;
    let codec = HeaderCodec::new("loopback-user", b"fixture-password", minute)?;
    let decoded = codec.decode(&datagram, minute)?;
    let wire = codec.encode(
        decoded.metadata,
        decoded.prefix_padding,
        decoded.suffix_padding,
    )?;
    for byte in wire {
        print!("{byte:02x}");
    }
    println!();
    Ok(())
}
