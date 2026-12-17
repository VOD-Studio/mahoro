//! AEAD-protected OpenVPN data packets for one negotiated key epoch.

mod cipher;

use std::io;

use cipher::Direction;
pub use cipher::Suite;

use crate::data_epoch::DataEpoch;
use crate::invalid;
use crate::key_method::SessionKeys;

const TAG_SIZE: usize = 16;

pub struct DataChannel {
    send: Direction,
    receive: Direction,
    epoch: DataEpoch,
}

impl DataChannel {
    pub fn new(
        keys: &SessionKeys,
        suite: Suite,
        peer_id: Option<u32>,
        key_id: u8,
    ) -> io::Result<Self> {
        Ok(Self {
            send: Direction::new(suite, &keys.send)?,
            receive: Direction::new(suite, &keys.receive)?,
            epoch: DataEpoch::new(peer_id, key_id)?,
        })
    }

    pub fn encrypt(&mut self, body: &[u8]) -> io::Result<Vec<u8>> {
        let id = self.epoch.next_id()?;
        let mut output = Vec::with_capacity(8 + TAG_SIZE + body.len());
        let header_len = self.epoch.append_header(&mut output);
        output.extend_from_slice(&id);
        output.resize(output.len() + TAG_SIZE, 0);
        output.extend_from_slice(body);
        let (header, encrypted) = output.split_at_mut(header_len + 4);
        let (tag, encrypted) = encrypted.split_at_mut(TAG_SIZE);
        let aad = if header_len == 1 {
            &header[1..]
        } else {
            header
        };
        tag.copy_from_slice(&self.send.seal(&id, aad, encrypted)?);
        Ok(output)
    }

    pub fn decrypt(&mut self, packet: &[u8]) -> io::Result<Vec<u8>> {
        let header_len = self.epoch.header_len(packet)?;
        let (header, encrypted) = packet
            .split_at_checked(header_len + 4)
            .ok_or_else(|| invalid("OpenVPN data packet too short"))?;
        let (tag, encrypted) = encrypted
            .split_first_chunk::<TAG_SIZE>()
            .filter(|(_, encrypted)| !encrypted.is_empty())
            .ok_or_else(|| invalid("OpenVPN data packet too short"))?;
        let id = header.last_chunk::<4>().expect("fixed packet ID");
        let aad = if header_len == 1 {
            &header[1..]
        } else {
            header
        };
        let mut body = encrypted.to_vec();
        self.receive.open(id, aad, tag, &mut body)?;
        self.epoch.accept_id(u32::from_be_bytes(*id))?;
        Ok(body)
    }
}
