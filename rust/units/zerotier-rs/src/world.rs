// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Signed planet and moon topology objects.

use std::{collections::HashSet, net::SocketAddr, sync::OnceLock};

use crate::{
    Identity, Result, identity, is_reserved, parse_address,
    wire::{Reader, append_socket},
};

pub const PLANET: u8 = 1;
pub const MOON: u8 = 127;
const EARTH: u64 = 149604618;
const MAX_ROOTS: usize = 4;
const MAX_ENDPOINTS: usize = 32;
const INVALID: &str = "invalid ZeroTier world";

#[derive(Debug, Clone)]
pub struct World {
    pub kind: u8,
    pub id: u64,
    pub timestamp: u64,
    pub signer: [u8; 64],
    pub signature: [u8; 96],
    pub roots: Vec<Root>,
}

#[derive(Debug, Clone)]
pub struct Root {
    pub identity: Identity,
    pub endpoints: Vec<SocketAddr>,
}

pub fn parse_orbit(world: &str, seed: &str) -> Result<(u64, u64)> {
    if world.len() != 16 {
        return Err("ZeroTier orbit world must be a 16-digit hexadecimal ID".to_owned());
    }
    let id = u64::from_str_radix(world, 16)
        .ok()
        .filter(|value| *value != 0 && !world.starts_with('+'))
        .ok_or("invalid ZeroTier orbit world ID")?;
    let seed = parse_address(seed)
        .map_err(|_| "ZeroTier orbit seed must be a 10-digit node ID".to_owned())?;
    Ok((id, seed))
}

impl World {
    pub fn default_planet() -> Result<Self> {
        static WORLD: OnceLock<Result<World>> = OnceLock::new();
        WORLD
            .get_or_init(|| {
                let world = Self::planet(include_bytes!("../default_planet.bin"))?;
                if world.id != EARTH {
                    return Err(INVALID.to_owned());
                }
                Ok(world)
            })
            .clone()
    }

    pub fn planet(data: &[u8]) -> Result<Self> {
        let (world, size) = Self::parse(data)?;
        if size != data.len() || world.kind != PLANET {
            return Err(INVALID.to_owned());
        }
        world.validate_roots()?;
        Ok(world)
    }

    pub fn parse(data: &[u8]) -> Result<(Self, usize)> {
        Self::read(&mut Reader::new(data)).map_err(|_| INVALID.to_owned())
    }

    fn read(input: &mut Reader<'_>) -> Result<(Self, usize)> {
        let kind = input.u8()?;
        if !matches!(kind, 0 | PLANET | MOON) {
            return Err(INVALID.to_owned());
        }
        let id = input.u64()?;
        let timestamp = input.u64()?;
        let signer = input.array()?;
        let signature = input.array()?;
        let count = input.u8()? as usize;
        if count > MAX_ROOTS {
            return Err(INVALID.to_owned());
        }
        let mut roots = Vec::with_capacity(count);
        for _ in 0..count {
            let identity = input.identity()?;
            let count = input.u8()? as usize;
            if count > MAX_ENDPOINTS {
                return Err(INVALID.to_owned());
            }
            let mut endpoints = Vec::with_capacity(count);
            for _ in 0..count {
                endpoints.push(input.socket()?.ok_or(INVALID)?);
            }
            roots.push(Root {
                identity,
                endpoints,
            });
        }
        if kind == MOON {
            input.sized()?;
        }
        Ok((
            Self {
                kind,
                id,
                timestamp,
                signer,
                signature,
                roots,
            },
            input.position(),
        ))
    }

    pub fn serialize(&self, for_signing: bool) -> Result<Vec<u8>> {
        if !matches!(self.kind, 0 | PLANET | MOON) || self.roots.len() > MAX_ROOTS {
            return Err(INVALID.to_owned());
        }
        let mut output = Vec::with_capacity(178 + self.roots.len() * 96);
        if for_signing {
            output.extend_from_slice(&[0x7f; 8]);
        }
        output.push(self.kind);
        output.extend_from_slice(&self.id.to_be_bytes());
        output.extend_from_slice(&self.timestamp.to_be_bytes());
        output.extend_from_slice(&self.signer);
        if !for_signing {
            output.extend_from_slice(&self.signature);
        }
        output.push(self.roots.len() as u8);
        for root in &self.roots {
            if is_reserved(root.identity.address) || root.endpoints.len() > MAX_ENDPOINTS {
                return Err(INVALID.to_owned());
            }
            root.identity.append_binary(&mut output, false);
            output.push(root.endpoints.len() as u8);
            for endpoint in &root.endpoints {
                if endpoint.port() == 0 {
                    return Err(INVALID.to_owned());
                }
                append_socket(&mut output, Some(*endpoint));
            }
        }
        if self.kind == MOON {
            output.extend_from_slice(&[0; 2]);
        }
        if for_signing {
            output.extend_from_slice(&[0xf7; 8]);
        }
        Ok(output)
    }

    pub fn accepts(&self, update: &Self) -> bool {
        self.kind != 0
            && self.id != 0
            && self.kind == update.kind
            && self.id == update.id
            && self.timestamp < update.timestamp
            && update
                .serialize(true)
                .is_ok_and(|message| identity::verify(&self.signer, &message, &update.signature))
    }

    pub fn validate_roots(&self) -> Result<()> {
        if self.id == 0
            || !matches!(self.kind, PLANET | MOON)
            || !(1..=MAX_ROOTS).contains(&self.roots.len())
        {
            return Err(INVALID.to_owned());
        }
        let mut seen = HashSet::new();
        for root in &self.roots {
            if !seen.insert(root.identity.address)
                || root.endpoints.len() > MAX_ENDPOINTS
                || root.endpoints.iter().any(|endpoint| endpoint.port() == 0)
                || root.identity.validate().is_err()
            {
                return Err(INVALID.to_owned());
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn embedded_planet_round_trips_and_rejects_truncation() {
        let world = World::default_planet().unwrap();
        let bytes = include_bytes!("../default_planet.bin");
        assert_eq!(&world.serialize(false).unwrap(), bytes);
        for size in 0..bytes.len() {
            assert!(World::parse(&bytes[..size]).is_err());
        }
        let mut extra = bytes.to_vec();
        extra.push(0);
        assert!(World::planet(&extra).is_err());
    }

    #[test]
    fn orbit_ids_have_fixed_width_and_seeds_are_not_reserved() {
        assert!(parse_orbit("0000000000000001", "0000000001").is_ok());
        for (id, seed) in [
            ("1", "1"),
            ("0000000000000000", "1234567890"),
            ("0000000000000001", "ff12345678"),
        ] {
            assert!(parse_orbit(id, seed).is_err());
        }
    }
}
