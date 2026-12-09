use std::io;

use super::{HandshakeRandoms, invalid};

pub(super) fn request(identifier: &[u8; 16], randoms: HandshakeRandoms) -> Vec<u8> {
    let mut data = Vec::with_capacity(86);
    for (field, value) in [
        (1, identifier.as_slice()),
        (2, &randoms.client),
        (3, &randoms.server),
    ] {
        data.extend_from_slice(&[(field << 3) | 2, value.len() as u8]);
        data.extend_from_slice(value);
    }
    data
}

pub(super) fn randoms(mut data: &[u8]) -> io::Result<(&[u8], &[u8])> {
    let (mut client, mut server) = (&[][..], &[][..]);
    while !data.is_empty() {
        let (field, wire) = tag(&mut data)?;
        match (field, wire) {
            (2, 2) => client = bytes(&mut data)?,
            (3, 2) => server = bytes(&mut data)?,
            _ => skip(&mut data, field, wire)?,
        }
    }
    Ok((client, server))
}

pub(super) fn response(mut data: &[u8]) -> io::Result<bool> {
    let mut enrolled = false;
    while !data.is_empty() {
        let (field, wire) = tag(&mut data)?;
        if (field, wire) == (1, 0) {
            enrolled = varint(&mut data)? != 0;
        } else {
            skip(&mut data, field, wire)?;
        }
    }
    Ok(enrolled)
}

fn varint(data: &mut &[u8]) -> io::Result<u64> {
    let mut value = 0;
    for shift in (0..70).step_by(7) {
        let byte = take(data, 1)?[0];
        value |= u64::from(byte & 0x7f) << shift;
        if byte < 0x80 {
            return Ok(value);
        }
    }
    if data.is_empty() {
        return Err(io::ErrorKind::UnexpectedEof.into());
    }
    Err(invalid("tlsmirror: invalid protobuf varint"))
}

fn tag(data: &mut &[u8]) -> io::Result<(u64, u64)> {
    let key = varint(data)?;
    let field = key >> 3;
    if field == 0 {
        return Err(invalid("tlsmirror: invalid protobuf field number"));
    }
    Ok((field, key & 7))
}

fn bytes<'a>(data: &mut &'a [u8]) -> io::Result<&'a [u8]> {
    let size = usize::try_from(varint(data)?).map_err(|_| io::ErrorKind::UnexpectedEof)?;
    take(data, size)
}

fn take<'a>(data: &mut &'a [u8], count: usize) -> io::Result<&'a [u8]> {
    let (value, remaining) = data
        .split_at_checked(count)
        .ok_or(io::ErrorKind::UnexpectedEof)?;
    *data = remaining;
    Ok(value)
}

fn skip(data: &mut &[u8], mut field: u64, mut wire: u64) -> io::Result<()> {
    let mut groups = Vec::new();
    loop {
        match wire {
            0 => {
                varint(data)?;
            }
            1 => {
                take(data, 8)?;
            }
            2 => {
                bytes(data)?;
            }
            3 => groups.push(field),
            4 => match groups.pop() {
                Some(start) if start == field => {}
                Some(_) => return Err(invalid("tlsmirror: mismatched protobuf end group")),
                None => return Err(invalid("tlsmirror: unexpected protobuf end group")),
            },
            5 => {
                take(data, 4)?;
            }
            _ => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("tlsmirror: unsupported enrollment protobuf wire type {wire}"),
                ));
            }
        }
        if groups.is_empty() {
            return Ok(());
        }
        (field, wire) = tag(data)?;
    }
}
