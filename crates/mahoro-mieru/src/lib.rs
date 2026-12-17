//! Wire codecs for ordinary Mieru sessions and carrier records.

pub mod low_entropy;
pub mod tcp_carrier;
pub mod tcp_metadata;
pub mod tcp_mux;
pub mod tcp_session;
pub mod traffic;
pub mod udp_header;

use std::io;

const SOCKS_VERSION: u8 = 5;
const PACKET_PREFIX: u8 = 0x00;
const PACKET_SUFFIX: u8 = 0xff;

/// Appends a SOCKS request or reply with an already encoded RFC 1928 address.
/// `code` is the command of a request or the status of a reply.
pub fn append_socks_message(output: &mut Vec<u8>, code: u8, address: &[u8]) {
    output.extend_from_slice(&[SOCKS_VERSION, code, 0]);
    output.extend_from_slice(address);
}

/// Reads the shared SOCKS header and returns the code and the bytes starting at
/// the address type. The caller can parse the address with its SOCKS codec.
pub fn decode_socks_header(input: &[u8]) -> io::Result<Option<(u8, &[u8])>> {
    let [version, code, _, remaining @ ..] = input else {
        return Ok(None);
    };
    if *version != SOCKS_VERSION {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid SOCKS version",
        ));
    }
    Ok(Some((*code, remaining)))
}

/// Appends the stream envelope around a SOCKS UDP relay datagram.
pub fn append_packet(output: &mut Vec<u8>, packet: &[u8]) -> io::Result<()> {
    let size = u16::try_from(packet.len()).map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "Mieru packet exceeds 65535 bytes",
        )
    })?;
    output.push(PACKET_PREFIX);
    output.extend_from_slice(&size.to_be_bytes());
    output.extend_from_slice(packet);
    output.push(PACKET_SUFFIX);
    Ok(())
}

/// One complete datagram and the bytes following it in the input stream.
#[derive(Debug, PartialEq, Eq)]
pub struct PacketFrame<'a> {
    pub packet: &'a [u8],
    pub remaining: &'a [u8],
}

/// Returns `None` until a complete frame is buffered. The input remains owned
/// by the caller, so it can retain an incomplete frame across reads.
pub fn decode_packet(input: &[u8]) -> io::Result<Option<PacketFrame<'_>>> {
    let [prefix, high, low, body @ ..] = input else {
        return Ok(None);
    };
    if *prefix != PACKET_PREFIX {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid Mieru packet prefix",
        ));
    }
    let size = usize::from(u16::from_be_bytes([*high, *low]));
    let Some((packet, tail)) = body.split_at_checked(size) else {
        return Ok(None);
    };
    let Some((suffix, remaining)) = tail.split_first() else {
        return Ok(None);
    };
    if *suffix != PACKET_SUFFIX {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid Mieru packet suffix",
        ));
    }
    Ok(Some(PacketFrame { packet, remaining }))
}
