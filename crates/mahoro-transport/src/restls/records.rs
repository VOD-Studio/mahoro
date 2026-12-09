use std::io;

use rand::RngExt;
use subtle::ConstantTimeEq;
use tokio::io::{AsyncRead, AsyncReadExt};

use super::script::Command;
use super::{ALERT, APPLICATION, CCS, HANDSHAKE, HEADER_LEN, Session, invalid};

const MAX_CIPHERTEXT: usize = 16_384 + 2048;
const AUTH_LEN: usize = 8;
const METADATA_LEN: usize = 4;
pub(super) const PAYLOAD_OFFSET: usize = AUTH_LEN + METADATA_LEN;
pub(super) const MAX_PLAINTEXT: usize = 16_384;

#[derive(Clone, Copy)]
pub(super) enum Direction {
    ToClient,
    ToServer,
}

impl Direction {
    pub(super) fn explicit_nonce(self, session: &Session) -> bool {
        match self {
            Self::ToClient => session.parrot_gcm,
            Self::ToServer => session.tls12_gcm,
        }
    }
}

#[derive(Default)]
pub(super) struct Reader {
    bytes: Vec<u8>,
    filled: usize,
}

impl Reader {
    pub(super) async fn next(
        &mut self,
        input: &mut (impl AsyncRead + Unpin + ?Sized),
    ) -> io::Result<Vec<u8>> {
        if self.bytes.is_empty() {
            self.bytes.resize(HEADER_LEN, 0);
        }
        self.fill(input).await?;
        if self.bytes.len() == HEADER_LEN {
            let [kind, major, minor, hi, lo] = self.bytes[..] else {
                unreachable!()
            };
            let size = usize::from(u16::from_be_bytes([hi, lo]));
            if !matches!(kind, CCS | ALERT | HANDSHAKE | APPLICATION)
                || major != 3
                || minor > 4
                || size > MAX_CIPHERTEXT
            {
                return Err(invalid("restls: invalid TLS record header"));
            }
            self.bytes.resize(HEADER_LEN + size, 0);
            self.fill(input).await?;
        }
        self.filled = 0;
        Ok(std::mem::take(&mut self.bytes))
    }

    async fn fill(&mut self, input: &mut (impl AsyncRead + Unpin + ?Sized)) -> io::Result<()> {
        while self.filled < self.bytes.len() {
            let count = input.read(&mut self.bytes[self.filled..]).await?;
            if count == 0 {
                return Err(io::ErrorKind::UnexpectedEof.into());
            }
            self.filled += count;
        }
        Ok(())
    }

    pub(super) fn take_partial(&mut self) -> Vec<u8> {
        self.bytes.truncate(std::mem::take(&mut self.filled));
        std::mem::take(&mut self.bytes)
    }
}

pub(super) fn open(
    session: &Session,
    direction: Direction,
    counter: u64,
    record: &[u8],
    finished: &[u8],
) -> io::Result<(Vec<u8>, Command)> {
    let error = || invalid("restls: bad record MAC");
    let explicit_nonce = direction.explicit_nonce(session);
    let offset = HEADER_LEN + if explicit_nonce { 8 } else { 0 };
    if record.len() < offset + PAYLOAD_OFFSET
        || record[..3] != [APPLICATION, 3, 3]
        || (explicit_nonce && record[HEADER_LEN..offset] != counter.wrapping_add(1).to_be_bytes())
    {
        return Err(error());
    }
    let (header, payload) = record.split_at(offset);
    let mac = session.record_auth(matches!(direction, Direction::ToClient), counter);
    let tag = mac
        .clone()
        .update(finished)
        .update(header)
        .update(&payload[AUTH_LEN..])
        .finalize();
    if !bool::from(tag.as_bytes()[..AUTH_LEN].ct_eq(&payload[..AUTH_LEN])) {
        return Err(error());
    }
    let mut fields: [u8; METADATA_LEN] = payload[AUTH_LEN..PAYLOAD_OFFSET].try_into().unwrap();
    let data = &payload[PAYLOAD_OFFSET..];
    mask_fields(mac, &mut fields, data);
    let [hi, lo, action, count] = fields;
    let length = usize::from(u16::from_be_bytes([hi, lo]));
    let command = Command::decode([action, count]).ok_or_else(error)?;
    let bytes = data.get(..length).ok_or_else(error)?;
    Ok((bytes.to_vec(), command))
}

pub(super) fn seal(
    session: &Session,
    direction: Direction,
    counter: u64,
    data: &[u8],
    padding: usize,
    command: Command,
    finished: &[u8],
) -> Vec<u8> {
    let explicit_nonce = direction.explicit_nonce(session);
    let offset = HEADER_LEN + if explicit_nonce { 8 } else { 0 };
    let mut record = vec![0; offset + PAYLOAD_OFFSET + data.len() + padding];
    let wire_length = (record.len() - HEADER_LEN) as u16;
    record[..3].copy_from_slice(&[APPLICATION, 3, 3]);
    record[3..HEADER_LEN].copy_from_slice(&wire_length.to_be_bytes());
    if explicit_nonce {
        record[HEADER_LEN..offset].copy_from_slice(&counter.wrapping_add(1).to_be_bytes());
    }
    let (header, payload) = record.split_at_mut(offset);
    let (auth, body) = payload.split_at_mut(AUTH_LEN);
    let (fields, bytes) = body.split_at_mut(METADATA_LEN);
    bytes[..data.len()].copy_from_slice(data);
    rand::rng().fill(&mut bytes[data.len()..]);
    fields[..2].copy_from_slice(&(data.len() as u16).to_be_bytes());
    fields[2..].copy_from_slice(&command.bytes());
    let mac = session.record_auth(matches!(direction, Direction::ToClient), counter);
    mask_fields(mac.clone(), fields, bytes);
    let tag = mac
        .clone()
        .update(finished)
        .update(header)
        .update(body)
        .finalize();
    auth.copy_from_slice(&tag.as_bytes()[..AUTH_LEN]);
    record
}

fn mask_fields(mut mac: blake3::Hasher, fields: &mut [u8], data: &[u8]) {
    let mask = mac.update(&data[..data.len().min(32)]).finalize();
    for (field, mask) in fields.iter_mut().zip(mask.as_bytes()) {
        *field ^= mask;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::AsyncWriteExt;

    #[tokio::test]
    async fn interrupted_record_read_retains_header_and_body() {
        let (mut writer, mut stream) = tokio::io::duplex(64);
        let mut reader = Reader::default();
        let record = [APPLICATION, 3, 3, 0, 3, 1, 2, 3];
        for (start, end) in [(0, 4), (4, 6)] {
            writer.write_all(&record[start..end]).await.unwrap();
            tokio::select! {
                biased;
                _ = reader.next(&mut stream) => panic!("record completed before its last byte"),
                _ = std::future::ready(()) => {},
            }
        }
        writer.write_all(&record[6..]).await.unwrap();
        assert_eq!(reader.next(&mut stream).await.unwrap(), record);
    }
}
