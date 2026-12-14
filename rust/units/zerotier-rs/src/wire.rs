// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Range-checked reads for the big-endian wire formats.

use crate::{Identity, Result, address::from_bytes, packet::INVALID};
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};

#[derive(Clone, Copy)]
pub struct Reader<'a> {
    data: &'a [u8],
    offset: usize,
}

impl<'a> Reader<'a> {
    pub fn new(data: &'a [u8]) -> Self {
        Self { data, offset: 0 }
    }
    pub fn position(&self) -> usize {
        self.offset
    }
    pub fn rest(&self) -> &'a [u8] {
        &self.data[self.offset..]
    }
    pub fn remaining(&self) -> usize {
        self.data.len() - self.offset
    }
    pub fn take(&mut self, size: usize) -> Result<&'a [u8]> {
        let data = self.rest().get(..size).ok_or(INVALID)?;
        self.offset += size;
        Ok(data)
    }
    pub fn array<const N: usize>(&mut self) -> Result<[u8; N]> {
        Ok(self.take(N)?.try_into().unwrap())
    }
    pub fn u8(&mut self) -> Result<u8> {
        Ok(self.array::<1>()?[0])
    }
    pub fn u16(&mut self) -> Result<u16> {
        Ok(u16::from_be_bytes(self.array()?))
    }
    pub fn u32(&mut self) -> Result<u32> {
        Ok(u32::from_be_bytes(self.array()?))
    }
    pub fn u64(&mut self) -> Result<u64> {
        Ok(u64::from_be_bytes(self.array()?))
    }
    pub fn address(&mut self) -> Result<u64> {
        Ok(from_bytes(self.array()?))
    }
    pub fn identity(&mut self) -> Result<Identity> {
        let (id, size) = Identity::parse_binary(self.rest())?;
        self.offset += size;
        Ok(id)
    }
    pub fn socket(&mut self) -> Result<Option<SocketAddr>> {
        match self.u8()? {
            0 => Ok(None),
            4 => Ok(Some(SocketAddr::new(
                Ipv4Addr::from(self.array::<4>()?).into(),
                self.u16()?,
            ))),
            6 => Ok(Some(SocketAddr::new(
                Ipv6Addr::from(self.array::<16>()?).into(),
                self.u16()?,
            ))),
            _ => Err(INVALID.to_owned()),
        }
    }
    pub fn sized(&mut self) -> Result<&'a [u8]> {
        let size = self.u16()?;
        self.take(size as usize)
    }
}

pub fn append_socket(buffer: &mut Vec<u8>, endpoint: Option<SocketAddr>) {
    let Some(endpoint) = endpoint else {
        buffer.push(0);
        return;
    };
    match endpoint {
        SocketAddr::V4(v4) => {
            buffer.push(4);
            buffer.extend_from_slice(&v4.ip().octets());
        }
        SocketAddr::V6(v6) => {
            buffer.push(6);
            buffer.extend_from_slice(&v6.ip().octets());
        }
    }
    buffer.extend_from_slice(&endpoint.port().to_be_bytes());
}
