// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Controller credentials, including delegated capabilities and membership qualifiers.

use crate::{
    Identity, Result, address::MASK, address_bytes, controller, packet::INVALID, parse_address,
    wire::Reader,
};
use sha2::{Digest, Sha384};
use std::{net::IpAddr, sync::Arc};

pub const MEMBERSHIP: u8 = 1;
pub const CAPABILITY: u8 = 2;
pub const TAG: u8 = 3;
pub const OWNERSHIP: u8 = 4;
pub const REVOCATION: u8 = 6;

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Membership {
    raw: Arc<[u8]>,
    pub signed_by: u64,
}

impl Membership {
    pub fn read(input: &mut Reader<'_>) -> Result<Self> {
        let data = input.rest();
        if input.u8()? != 1 {
            return Err(INVALID.into());
        }
        let count = input.u16()?;
        if !(1..=8).contains(&count) {
            return Err(INVALID.into());
        }
        let mut last = 0;
        for _ in 0..count {
            let id = input.u64()?;
            if id < last {
                return Err(INVALID.into());
            }
            last = id;
            input.take(16)?;
        }
        let signed_by = input.address()?;
        if signed_by != 0 {
            input.take(96)?;
        }
        Ok(Self {
            raw: Arc::from(&data[..data.len() - input.remaining()]),
            signed_by,
        })
    }

    pub fn legacy(value: &[u8]) -> Result<Self> {
        let mut parts = value
            .split(|&b| b == 0)
            .next()
            .unwrap()
            .splitn(5, |&b| b == b':');
        if parts.next() != Some(b"1") {
            return Err(INVALID.into());
        }
        let data = hex::decode(parts.next().ok_or(INVALID)?).map_err(|_| INVALID)?;
        if data.is_empty() || !data.len().is_multiple_of(24) || data.len() > 8 * 24 {
            return Err(INVALID.into());
        }
        let mut qualifiers: Vec<_> = data.as_chunks::<24>().0.iter().collect();
        qualifiers.sort_by_key(|chunk| &chunk[..8]);
        qualifiers.dedup_by_key(|chunk| &chunk[..8]);
        let signed_by =
            parse_address(std::str::from_utf8(parts.next().ok_or(INVALID)?).map_err(|_| INVALID)?)
                .map_err(|_| INVALID)?;
        let mut raw = vec![1, 0, qualifiers.len() as u8];
        for chunk in qualifiers {
            raw.extend_from_slice(chunk)
        }
        raw.extend_from_slice(&address_bytes(signed_by));
        let mut signature = [0u8; 96];
        hex::decode_to_slice(parts.next().ok_or(INVALID)?, &mut signature).map_err(|_| INVALID)?;
        raw.extend_from_slice(&signature);
        Ok(Self {
            raw: raw.into(),
            signed_by,
        })
    }

    pub fn bytes(&self) -> &[u8] {
        &self.raw
    }
    fn signed_data(&self) -> &[u8] {
        &self.raw[3..3 + 24 * usize::from(self.raw[2])]
    }
    fn qualifiers(&self) -> impl DoubleEndedIterator<Item = (u64, u64, u64)> + '_ {
        self.signed_data().as_chunks::<24>().0.iter().map(|chunk| {
            let mut r = Reader::new(chunk);
            (r.u64().unwrap(), r.u64().unwrap(), r.u64().unwrap())
        })
    }
    fn value(&self, id: u64) -> u64 {
        self.qualifiers()
            .find(|&(kind, _, _)| kind == id)
            .map_or(0, |(_, value, _)| value)
    }
    pub fn timestamp(&self) -> u64 {
        self.value(0)
    }
    pub fn network_id(&self) -> u64 {
        self.value(1)
    }
    pub fn issued_to(&self) -> u64 {
        self.value(2) & MASK
    }
    pub fn verify(&self, identity: &Identity) -> bool {
        self.signed_by != 0
            && self.signed_by == identity.address
            && self.signed_by == controller(self.network_id())
            && identity.verify(self.signed_data(), &self.raw[self.raw.len() - 96..])
    }

    /// The issuer chooses the allowed variance for each qualifier independently.
    pub fn agrees_with(&self, other: &Self, peer: &Identity) -> bool {
        let other_value = |id: u64| {
            other
                .qualifiers()
                .rev()
                .find(|&(kind, _, _)| kind == id)
                .map(|(_, value, _)| value)
        };
        let mut check_hash = false;
        for (id, value, max_delta) in self.qualifiers() {
            if other_value(id).is_none_or(|v| v.abs_diff(value) > max_delta) {
                return false;
            }
            check_hash |= (3..=6).contains(&id);
        }
        if !check_hash {
            return true;
        }
        let hash = Sha384::new()
            .chain_update(address_bytes(peer.address))
            .chain_update(peer.public_key())
            .finalize();
        hash[..32]
            .as_chunks::<8>()
            .0
            .iter()
            .enumerate()
            .all(|(i, bytes)| other_value(i as u64 + 3) == Some(u64::from_be_bytes(*bytes)))
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Rule {
    pub kind: u8,
    pub value: Vec<u8>,
}

impl Rule {
    fn read(input: &mut Reader<'_>) -> Result<Self> {
        let kind = input.u8()?;
        let length = usize::from(input.u8()?);
        Ok(Self {
            kind,
            value: input.take(length)?.to_vec(),
        })
    }
    pub fn parse(data: &[u8]) -> Result<Vec<Self>> {
        let mut input = Reader::new(data);
        let mut rules = Vec::new();
        while input.remaining() != 0 && rules.len() < 1024 {
            rules.push(Self::read(&mut input).map_err(|_| crate::dictionary::INVALID)?);
        }
        Ok(rules)
    }
}

#[derive(Clone, Debug)]
pub enum Claim {
    Tag(u32),
    Ownership(Vec<(u8, [u8; 16])>),
    Capability(Vec<Rule>),
    Revocation {
        credential_type: u8,
        credential_id: u32,
        threshold: u64,
        flags: u64,
    },
}

#[derive(Clone, Debug)]
struct Signature {
    from: u64,
    to: u64,
    offset: usize,
}

#[derive(Clone, Debug)]
pub struct Credential {
    pub network_id: u64,
    pub timestamp: u64,
    pub id: u32,
    pub claim: Claim,
    raw: Arc<[u8]>,
    signed_len: usize,
    signatures: Vec<Signature>,
}

impl Credential {
    pub fn bytes(&self) -> &[u8] {
        &self.raw
    }
    pub fn issued_to(&self) -> u64 {
        self.signatures.last().map_or(0, |s| s.to)
    }
    pub fn signed_by(&self) -> u64 {
        self.signatures.first().map_or(0, |s| s.from)
    }
    pub fn kind(&self) -> u8 {
        match self.claim {
            Claim::Tag(_) => TAG,
            Claim::Ownership(_) => OWNERSHIP,
            Claim::Capability(_) => CAPABILITY,
            Claim::Revocation { .. } => REVOCATION,
        }
    }
    pub fn read(input: &mut Reader<'_>, kind: u8) -> Result<Self> {
        let data = input.rest();
        let start = input.position();
        let (network_id, timestamp, id) = match kind {
            REVOCATION => {
                input.take(4)?;
                let id = input.u32()?;
                let network_id = input.u64()?;
                input.take(4)?;
                (network_id, 0, id)
            }
            TAG | CAPABILITY | OWNERSHIP => {
                let network_id = input.u64()?;
                let timestamp = input.u64()?;
                if kind == OWNERSHIP {
                    input.take(8)?;
                }
                (network_id, timestamp, input.u32()?)
            }
            _ => return Err(INVALID.into()),
        };
        let mut max_custody = 0;
        let mut claim = match kind {
            TAG => Claim::Tag(input.u32()?),
            OWNERSHIP => {
                let count = input.u16()?;
                if count > 16 {
                    return Err(INVALID.into());
                }
                let mut things = Vec::with_capacity(count.into());
                for _ in 0..count {
                    let kind = input.u8()?;
                    if !(1..=3).contains(&kind) {
                        return Err(INVALID.into());
                    }
                    things.push((kind, input.array()?));
                }
                Claim::Ownership(things)
            }
            CAPABILITY => {
                let count = input.u16()?;
                if count > 64 {
                    return Err(INVALID.into());
                }
                let rules = (0..count)
                    .map(|_| Rule::read(input))
                    .collect::<Result<_>>()?;
                max_custody = input.u8()?;
                if !(1..=7).contains(&max_custody) {
                    return Err(INVALID.into());
                }
                Claim::Capability(rules)
            }
            REVOCATION => Claim::Revocation {
                credential_id: input.u32()?,
                threshold: input.u64()?,
                flags: input.u64()?,
                credential_type: 0,
            },
            _ => unreachable!(),
        };
        let mut signed_len = input.position() - start;
        let mut signatures = Vec::new();
        loop {
            let to = input.address()?;
            if kind == CAPABILITY && to == 0 {
                break;
            }
            let from = input.address()?;
            if kind == CAPABILITY && (from == 0 || signatures.len() >= usize::from(max_custody)) {
                return Err(INVALID.into());
            }
            if let Claim::Revocation {
                credential_type, ..
            } = &mut claim
            {
                *credential_type = input.u8()?;
                if !(MEMBERSHIP..=OWNERSHIP).contains(credential_type) {
                    return Err(INVALID.into());
                }
            }
            if kind != CAPABILITY {
                signed_len = input.position() - start;
            }
            if input.u8()? != 1 || input.u16()? != 96 {
                return Err(INVALID.into());
            }
            signatures.push(Signature {
                from,
                to,
                offset: input.position() - start,
            });
            input.take(96)?;
            if kind != CAPABILITY {
                break;
            }
        }
        input.sized()?;
        Ok(Self {
            network_id,
            timestamp,
            id,
            claim,
            raw: Arc::from(&data[..input.position() - start]),
            signed_len,
            signatures,
        })
    }

    /// The missing signer, if any, is returned for a deferred WHOIS lookup.
    pub fn verify<'a>(
        &self,
        lookup: impl Fn(u64) -> Option<&'a Identity>,
    ) -> std::result::Result<bool, u64> {
        if self.signatures.is_empty()
            || (self.kind() != CAPABILITY && (self.network_id == 0 || self.issued_to() == 0))
        {
            return Ok(false);
        }
        let mut body = Vec::with_capacity(self.signed_len + 18);
        body.extend_from_slice(&[0x7f; 8]);
        body.extend_from_slice(&self.raw[..self.signed_len]);
        if self.kind() == REVOCATION {
            // These two reserved fields must be zero in the signed representation.
            body[8..12].fill(0);
            body[24..28].fill(0);
        }
        body.extend_from_slice(&[0; 2]);
        body.extend_from_slice(&[0x7f; 8]);
        let mut expected = controller(self.network_id);
        for signature in &self.signatures {
            if signature.from != expected {
                return Ok(false);
            }
            let identity = lookup(expected).ok_or(expected)?;
            if identity.address != expected
                || !identity.verify(&body, &self.raw[signature.offset..signature.offset + 96])
            {
                return Ok(false);
            }
            expected = signature.to;
        }
        Ok(true)
    }

    fn owns(&self, kind: u8, value: &[u8]) -> bool {
        matches!(&self.claim,Claim::Ownership(things) if things.iter().any(|(t,v)|*t==kind && v.starts_with(value)))
    }
    pub fn owns_mac(&self, mac: [u8; 6]) -> bool {
        self.owns(1, &mac)
    }
    pub fn owns_ip(&self, ip: IpAddr) -> bool {
        match ip.to_canonical() {
            IpAddr::V4(v4) => self.owns(2, &v4.octets()),
            IpAddr::V6(v6) => self.owns(3, &v6.octets()),
        }
    }
}

// Network equality disregards unrecognized extensions after all signatures.
impl PartialEq for Credential {
    fn eq(&self, other: &Self) -> bool {
        fn core(value: &Credential) -> &[u8] {
            let end = value
                .signatures
                .last()
                .map_or(value.signed_len, |s| s.offset + 96);
            &value.raw[..end]
        }
        self.kind() == other.kind() && core(self) == core(other)
    }
}
impl Eq for Credential {}
