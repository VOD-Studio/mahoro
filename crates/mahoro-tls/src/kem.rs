//! Hybrid X25519 and ML-KEM-768 groups for the ring-backed TLS provider.

use ml_kem::ml_kem_768::{Ciphertext, DecapsulationKey, EncapsulationKey};
use ml_kem::{Decapsulate, Encapsulate, Kem, KeyExport, MlKem768, TryKeyInit};
use rustls_shaped::crypto::ring::kx_group::X25519;
use rustls_shaped::crypto::{
    ActiveKeyExchange, CompletedKeyExchange, SharedSecret, SupportedKxGroup,
};
use rustls_shaped::ffdhe_groups::FfdheGroup;
use rustls_shaped::{Error, NamedGroup, PeerMisbehaved, ProtocolVersion};
use sha3::{Digest, Sha3_256};
use shake::{ExtendableOutput, Shake256, Update, XofReader};
use zeroize::Zeroizing;

const ENCAPSULATION_KEY_LEN: usize = 1184;
const CIPHERTEXT_LEN: usize = 1088;
const X25519_LEN: usize = 32;
const INVALID_SHARE: Error = Error::PeerMisbehaved(PeerMisbehaved::InvalidKeyShare);

pub(crate) const KYBER_DRAFT00_GROUP_ID: u16 = 0x6399;
pub(crate) static X25519_KYBER768_DRAFT00: &dyn SupportedKxGroup = &Hybrid768::KyberDraft00;
pub(crate) static X25519_MLKEM768: &dyn SupportedKxGroup = &Hybrid768::MlKem {
    reuse_x25519: false,
};
pub(crate) static X25519_MLKEM768_REUSE_X25519: &dyn SupportedKxGroup =
    &Hybrid768::MlKem { reuse_x25519: true };

#[derive(Clone, Copy, Debug)]
enum Hybrid768 {
    MlKem { reuse_x25519: bool },
    KyberDraft00,
}

impl Hybrid768 {
    fn split_share(self, share: &[u8], kem_len: usize) -> (&[u8], &[u8]) {
        match self {
            Self::MlKem { .. } => {
                let (kem, x25519) = share.split_at(kem_len);
                (x25519, kem)
            }
            Self::KyberDraft00 => share.split_at(X25519_LEN),
        }
    }

    fn share_parts<'a>(self, x25519: &'a [u8], kem: &'a [u8]) -> [&'a [u8]; 2] {
        match self {
            Self::MlKem { .. } => [kem, x25519],
            Self::KyberDraft00 => [x25519, kem],
        }
    }

    fn shared_secret(
        self,
        classical: &SharedSecret,
        kem: &[u8],
        ciphertext: &[u8],
    ) -> SharedSecret {
        match self {
            Self::MlKem { .. } => SharedSecret::from([kem, classical.secret_bytes()].concat()),
            Self::KyberDraft00 => {
                // The draft's Kyber secret adds a KDF step to ML-KEM's result.
                let mut kdf = Shake256::default();
                kdf.update(kem);
                kdf.update(&Sha3_256::digest(ciphertext));
                let mut kyber = Zeroizing::new([0; 32]);
                kdf.finalize_xof().read(kyber.as_mut());
                SharedSecret::from([classical.secret_bytes(), kyber.as_slice()].concat())
            }
        }
    }
}

impl SupportedKxGroup for Hybrid768 {
    fn start(&self) -> Result<Box<dyn ActiveKeyExchange>, Error> {
        let x25519 = X25519.start()?;
        let (ml_kem, encapsulation_key) = MlKem768::generate_keypair();
        let share = self
            .share_parts(x25519.pub_key(), encapsulation_key.to_bytes().as_slice())
            .concat();
        Ok(Box::new(Pending {
            ml_kem,
            x25519,
            share,
            hybrid: *self,
        }))
    }

    fn start_and_complete(&self, peer: &[u8]) -> Result<CompletedKeyExchange, Error> {
        let peer: &[u8; ENCAPSULATION_KEY_LEN + X25519_LEN] =
            peer.try_into().map_err(|_| INVALID_SHARE)?;
        let (x25519_share, kem_share) = self.split_share(peer, ENCAPSULATION_KEY_LEN);
        let x25519 = X25519.start()?;
        let key = EncapsulationKey::new_from_slice(kem_share).map_err(|_| INVALID_SHARE)?;
        let x25519_public = x25519.pub_key().to_vec();
        let classical = x25519.complete(x25519_share)?;
        let (ciphertext, post_quantum) = key.encapsulate();
        let post_quantum = Zeroizing::new(post_quantum);
        Ok(CompletedKeyExchange {
            group: self.name(),
            pub_key: self
                .share_parts(&x25519_public, ciphertext.as_slice())
                .concat(),
            secret: self.shared_secret(&classical, post_quantum.as_slice(), ciphertext.as_slice()),
        })
    }

    fn name(&self) -> NamedGroup {
        match self {
            Self::MlKem { .. } => NamedGroup::X25519MLKEM768,
            Self::KyberDraft00 => NamedGroup::Unknown(KYBER_DRAFT00_GROUP_ID),
        }
    }

    fn usable_for_version(&self, version: ProtocolVersion) -> bool {
        version == ProtocolVersion::TLSv1_3
    }

    fn ffdhe_group(&self) -> Option<FfdheGroup<'static>> {
        None
    }
}

struct Pending {
    ml_kem: DecapsulationKey,
    x25519: Box<dyn ActiveKeyExchange>,
    share: Vec<u8>,
    hybrid: Hybrid768,
}

impl ActiveKeyExchange for Pending {
    fn complete(self: Box<Self>, peer: &[u8]) -> Result<SharedSecret, Error> {
        let peer: &[u8; CIPHERTEXT_LEN + X25519_LEN] =
            peer.try_into().map_err(|_| INVALID_SHARE)?;
        let (x25519_share, ciphertext) = self.hybrid.split_share(peer, CIPHERTEXT_LEN);
        let ciphertext: &Ciphertext = ciphertext.try_into().map_err(|_| INVALID_SHARE)?;
        let classical = self.x25519.complete(x25519_share)?;
        let post_quantum = Zeroizing::new(self.ml_kem.decapsulate(ciphertext));
        Ok(self
            .hybrid
            .shared_secret(&classical, post_quantum.as_slice(), ciphertext.as_slice()))
    }

    fn pub_key(&self) -> &[u8] {
        &self.share
    }

    fn group(&self) -> NamedGroup {
        self.hybrid.name()
    }

    fn hybrid_component(&self) -> Option<(NamedGroup, &[u8])> {
        matches!(self.hybrid, Hybrid768::MlKem { reuse_x25519: true })
            .then(|| (NamedGroup::X25519, self.x25519.pub_key()))
    }

    fn complete_hybrid_component(
        self: Box<Self>,
        peer_pub_key: &[u8],
    ) -> Result<SharedSecret, Error> {
        self.x25519.complete(peer_pub_key)
    }

    fn ffdhe_group(&self) -> Option<FfdheGroup<'static>> {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hybrid_exchange_accepts_valid_shares_and_rejects_invalid_inputs() {
        for (group, x25519_offset) in [
            (X25519_MLKEM768, CIPHERTEXT_LEN),
            (X25519_KYBER768_DRAFT00, 0),
        ] {
            let client = group.start().unwrap();
            let malformed = &client.pub_key()[..client.pub_key().len() - 1];
            assert!(group.start_and_complete(malformed).is_err());
            let server = group.start_and_complete(client.pub_key()).unwrap();
            let secret = client.complete(&server.pub_key).unwrap();
            assert_eq!(secret.secret_bytes(), server.secret.secret_bytes());
            assert_eq!(secret.secret_bytes().len(), 64);

            let client = group.start().unwrap();
            let mut server = group.start_and_complete(client.pub_key()).unwrap();
            server.pub_key[x25519_offset..x25519_offset + X25519_LEN].fill(0);
            assert!(client.complete(&server.pub_key).is_err());
        }
    }
}
