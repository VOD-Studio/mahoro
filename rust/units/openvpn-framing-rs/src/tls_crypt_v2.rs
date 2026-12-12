//! Client support for an existing OpenVPN tls-crypt-v2 key.

use std::io;

use zeroize::Zeroizing;

use crate::tls_crypt::{OpenedControl, Role, STATIC_KEY_LEN, TlsCrypt};
use crate::{ControlOpcode, ControlPacket, invalid};

const CLIENT_KEY_LABEL: &str = "OpenVPN tls-crypt-v2 client key";

#[derive(Clone)]
pub struct TlsCryptV2 {
    crypt: TlsCrypt,
    wrapped_key: Zeroizing<Vec<u8>>,
}

impl TlsCryptV2 {
    pub fn from_pem(input: &[u8]) -> io::Result<Self> {
        let block = pem::parse(input).map_err(|_| invalid("invalid tls-crypt-v2 client PEM"))?;
        let is_client_key = block.tag() == CLIENT_KEY_LABEL;
        let bytes = Zeroizing::new(block.into_contents());
        if !is_client_key {
            return Err(invalid("invalid tls-crypt-v2 client PEM"));
        }
        let (static_key, wrapped) = bytes
            .split_first_chunk::<STATIC_KEY_LEN>()
            .filter(|(_, wrapped)| !wrapped.is_empty())
            .ok_or_else(|| invalid("tls-crypt-v2 client PEM missing wrapped key"))?;
        Ok(Self {
            crypt: TlsCrypt::new(static_key, Role::Client),
            wrapped_key: Zeroizing::new(wrapped.to_vec()),
        })
    }

    /// The initial V3 client reset includes the wrapped key as an opaque suffix.
    /// Retransmissions of that reset also carry the suffix.
    pub fn protect(
        &self,
        packet: &ControlPacket<'_>,
        packet_id: u32,
        unix_time: u32,
    ) -> io::Result<Vec<u8>> {
        let mut output = self.crypt.protect(packet, packet_id, unix_time)?;
        if packet.opcode == ControlOpcode::HardResetClientV3 && packet.message_id == 0 {
            output.extend_from_slice(&self.wrapped_key);
        }
        Ok(output)
    }

    pub fn unprotect(&self, input: &[u8]) -> io::Result<OpenedControl> {
        self.crypt.unprotect(input)
    }
}
