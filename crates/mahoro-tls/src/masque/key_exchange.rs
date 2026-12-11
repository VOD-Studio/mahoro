//! The pinned Mihomo client's TLS key agreement groups for MASQUE.

use std::marker::PhantomData;
use std::sync::Arc;

use ml_kem::kem::Seed;
use ml_kem::{
    Ciphertext, Decapsulate, Encapsulate, FromSeed, Kem, KeyExport, MlKem768, MlKem1024, TryKeyInit,
};
use rustls_jls as quic;
use rustls_shaped as shaped;
use shaped::crypto::ring::kx_group::{SECP256R1, SECP384R1};
use shaped::crypto::{ActiveKeyExchange, CompletedKeyExchange, SharedSecret, SupportedKxGroup};
use shaped::ffdhe_groups::FfdheGroup;
use shaped::{Error, NamedGroup, PeerMisbehaved, ProtocolVersion};
use zeroize::Zeroizing;

const INVALID_SHARE: Error = Error::PeerMisbehaved(PeerMisbehaved::InvalidKeyShare);

static P256_MLKEM768: NistHybrid<MlKem768> = NistHybrid {
    name: NamedGroup::secp256r1MLKEM768,
    classical: SECP256R1,
    share_size: 65,
    kem: PhantomData,
};
static P384_MLKEM1024: NistHybrid<MlKem1024> = NistHybrid {
    name: NamedGroup::Unknown(0x11ed),
    classical: SECP384R1,
    share_size: 97,
    kem: PhantomData,
};

pub(super) fn configure_stream(provider: &mut shaped::crypto::CryptoProvider) {
    provider.kx_groups.splice(
        ..0,
        [
            crate::kem::X25519_MLKEM768_REUSE_X25519,
            &P256_MLKEM768,
            &P384_MLKEM1024,
        ],
    );
    provider.kx_groups.push(crate::p521_kx::GROUP);
}

pub(super) fn configure_quic(provider: &mut Arc<quic::crypto::CryptoProvider>) {
    static X25519: QuicGroup = QuicGroup(crate::kem::X25519_MLKEM768_REUSE_X25519);
    static P256: QuicGroup = QuicGroup(&P256_MLKEM768);
    static P384: QuicGroup = QuicGroup(&P384_MLKEM1024);
    static P521: QuicGroup = QuicGroup(crate::p521_kx::GROUP);
    let groups = &mut Arc::make_mut(provider).kx_groups;
    let extra: [&dyn quic::crypto::SupportedKxGroup; 3] = [&X25519, &P256, &P384];
    let p521_name = quic_group(crate::p521_kx::GROUP.name());
    groups.retain(|group| {
        let name = group.name();
        name != p521_name && !extra.iter().any(|candidate| candidate.name() == name)
    });
    groups.splice(..0, extra);
    groups.push(&P521);
}

#[derive(Debug)]
struct NistHybrid<K> {
    name: NamedGroup,
    classical: &'static dyn SupportedKxGroup,
    share_size: usize,
    kem: PhantomData<K>,
}

impl<K> SupportedKxGroup for NistHybrid<K>
where
    K: FromSeed,
    K::DecapsulationKey: Decapsulate + Send + Sync,
    K::EncapsulationKey: KeyExport + TryKeyInit,
{
    fn start(&self) -> Result<Box<dyn ActiveKeyExchange>, Error> {
        let classical = self.classical.start()?;
        let mut seed = Zeroizing::new(Seed::<K>::default());
        getrandom::fill(seed.as_mut_slice()).map_err(|_| Error::FailedToGetRandomBytes)?;
        let (secret, encapsulation_key) = K::from_seed(&seed);
        let share = [classical.pub_key(), encapsulation_key.to_bytes().as_slice()].concat();
        Ok(Box::new(NistExchange::<K> {
            name: self.name,
            share_size: self.share_size,
            classical,
            secret,
            share,
        }))
    }

    fn start_and_complete(&self, peer: &[u8]) -> Result<CompletedKeyExchange, Error> {
        let (classical_share, kem_share) = peer
            .split_at_checked(self.share_size)
            .ok_or(INVALID_SHARE)?;
        let encapsulation_key =
            K::EncapsulationKey::new_from_slice(kem_share).map_err(|_| INVALID_SHARE)?;
        let classical = self.classical.start_and_complete(classical_share)?;
        let (ciphertext, kem_secret) = encapsulation_key.encapsulate();
        let kem_secret = Zeroizing::new(kem_secret);
        Ok(CompletedKeyExchange {
            group: self.name,
            pub_key: [classical.pub_key.as_slice(), ciphertext.as_slice()].concat(),
            secret: SharedSecret::from(
                [classical.secret.secret_bytes(), kem_secret.as_slice()].concat(),
            ),
        })
    }

    fn name(&self) -> NamedGroup {
        self.name
    }

    fn usable_for_version(&self, version: ProtocolVersion) -> bool {
        version == ProtocolVersion::TLSv1_3
    }

    fn ffdhe_group(&self) -> Option<FfdheGroup<'static>> {
        None
    }
}

struct NistExchange<K: Kem> {
    name: NamedGroup,
    share_size: usize,
    classical: Box<dyn ActiveKeyExchange>,
    secret: K::DecapsulationKey,
    share: Vec<u8>,
}

impl<K: Kem<DecapsulationKey: Decapsulate + Send + Sync>> ActiveKeyExchange for NistExchange<K> {
    fn complete(self: Box<Self>, peer: &[u8]) -> Result<SharedSecret, Error> {
        let (classical_share, kem_share) = peer
            .split_at_checked(self.share_size)
            .ok_or(INVALID_SHARE)?;
        let ciphertext: &Ciphertext<K> = kem_share.try_into().map_err(|_| INVALID_SHARE)?;
        let classical = self.classical.complete(classical_share)?;
        let kem_secret = Zeroizing::new(self.secret.decapsulate(ciphertext));
        // In both NIST-curve hybrids, the ECDHE secret precedes the ML-KEM secret.
        Ok(SharedSecret::from(
            [classical.secret_bytes(), kem_secret.as_slice()].concat(),
        ))
    }

    fn pub_key(&self) -> &[u8] {
        &self.share
    }

    fn group(&self) -> NamedGroup {
        self.name
    }

    fn hybrid_component(&self) -> Option<(NamedGroup, &[u8])> {
        Some((self.classical.group(), self.classical.pub_key()))
    }

    fn complete_hybrid_component(self: Box<Self>, peer: &[u8]) -> Result<SharedSecret, Error> {
        self.classical.complete(peer)
    }
}

// QUIC's rustls fork has the same group API with separate types.
#[derive(Debug)]
struct QuicGroup(&'static dyn SupportedKxGroup);

impl quic::crypto::SupportedKxGroup for QuicGroup {
    fn start(&self) -> Result<Box<dyn quic::crypto::ActiveKeyExchange>, quic::Error> {
        let exchange = self.0.start().map_err(quic_error)?;
        Ok(Box::new(QuicExchange(exchange)))
    }

    fn start_and_complete(
        &self,
        peer: &[u8],
    ) -> Result<quic::crypto::CompletedKeyExchange, quic::Error> {
        let exchange = self.0.start_and_complete(peer).map_err(quic_error)?;
        Ok(quic::crypto::CompletedKeyExchange {
            group: quic_group(exchange.group),
            pub_key: exchange.pub_key,
            secret: exchange.secret.secret_bytes().into(),
        })
    }

    fn name(&self) -> quic::NamedGroup {
        quic_group(self.0.name())
    }

    fn usable_for_version(&self, version: quic::ProtocolVersion) -> bool {
        self.0
            .usable_for_version(ProtocolVersion::from(u16::from(version)))
    }

    fn ffdhe_group(&self) -> Option<quic::ffdhe_groups::FfdheGroup<'static>> {
        None
    }
}

struct QuicExchange(Box<dyn ActiveKeyExchange>);

impl quic::crypto::ActiveKeyExchange for QuicExchange {
    fn complete(self: Box<Self>, peer: &[u8]) -> Result<quic::crypto::SharedSecret, quic::Error> {
        let secret = self.0.complete(peer).map_err(quic_error)?;
        Ok(secret.secret_bytes().into())
    }

    fn pub_key(&self) -> &[u8] {
        self.0.pub_key()
    }

    fn group(&self) -> quic::NamedGroup {
        quic_group(self.0.group())
    }

    fn hybrid_component(&self) -> Option<(quic::NamedGroup, &[u8])> {
        let (group, share) = self.0.hybrid_component()?;
        Some((quic_group(group), share))
    }

    fn complete_hybrid_component(
        self: Box<Self>,
        peer: &[u8],
    ) -> Result<quic::crypto::SharedSecret, quic::Error> {
        let secret = self.0.complete_hybrid_component(peer).map_err(quic_error)?;
        Ok(secret.secret_bytes().into())
    }
}

fn quic_group(group: NamedGroup) -> quic::NamedGroup {
    quic::NamedGroup::from(u16::from(group))
}

fn quic_error(error: Error) -> quic::Error {
    match error {
        Error::FailedToGetRandomBytes => quic::Error::FailedToGetRandomBytes,
        Error::PeerMisbehaved(PeerMisbehaved::InvalidKeyShare) => {
            quic::Error::PeerMisbehaved(quic::PeerMisbehaved::InvalidKeyShare)
        }
        error => quic::Error::General(error.to_string()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nist_hybrids_agree_and_reject_incomplete_key_shares() {
        let cases: [(&dyn SupportedKxGroup, usize, usize, usize); 2] = [
            (&P256_MLKEM768, 1249, 1153, 64),
            (&P384_MLKEM1024, 1665, 1665, 80),
        ];
        for (group, client_size, server_size, secret_size) in cases {
            let client = group.start().unwrap();
            let client_share = client.pub_key();
            assert_eq!(client_share.len(), client_size);
            assert!(
                group
                    .start_and_complete(&client_share[..client_size - 1])
                    .is_err()
            );

            let server = group.start_and_complete(client_share).unwrap();
            assert_eq!(server.pub_key.len(), server_size);
            assert_eq!(server.secret.secret_bytes().len(), secret_size);
            let shared = client.complete(&server.pub_key).unwrap();
            assert_eq!(shared.secret_bytes(), server.secret.secret_bytes());

            let client = group.start().unwrap();
            assert!(client.complete(&server.pub_key[..server_size - 1]).is_err());
        }
    }
}
