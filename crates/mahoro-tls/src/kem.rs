//! X25519MLKEM768 for the ring-backed TLS provider.

use ml_kem::ml_kem_768::{Ciphertext, DecapsulationKey, EncapsulationKey};
use ml_kem::{Decapsulate, Encapsulate, Kem, KeyExport, MlKem768, TryKeyInit};
use rustls_shaped::crypto::ring::kx_group::X25519;
use rustls_shaped::crypto::{
    ActiveKeyExchange, CompletedKeyExchange, SharedSecret, SupportedKxGroup,
};
use rustls_shaped::ffdhe_groups::FfdheGroup;
use rustls_shaped::{Error, NamedGroup, PeerMisbehaved, ProtocolVersion};
use zeroize::Zeroizing;

const ENCAPSULATION_KEY_LEN: usize = 1184;
const CIPHERTEXT_LEN: usize = 1088;
const X25519_LEN: usize = 32;
const INVALID_SHARE: Error = Error::PeerMisbehaved(PeerMisbehaved::InvalidKeyShare);

pub(crate) static X25519_MLKEM768: &dyn SupportedKxGroup = &X25519MlKem768 {
    reuse_x25519: false,
};
pub(crate) static X25519_MLKEM768_REUSE_X25519: &dyn SupportedKxGroup =
    &X25519MlKem768 { reuse_x25519: true };

#[derive(Debug)]
struct X25519MlKem768 {
    reuse_x25519: bool,
}

impl SupportedKxGroup for X25519MlKem768 {
    fn start(&self) -> Result<Box<dyn ActiveKeyExchange>, Error> {
        let x25519 = X25519.start()?;
        let (ml_kem, encapsulation_key) = MlKem768::generate_keypair();
        let share = [encapsulation_key.to_bytes().as_slice(), x25519.pub_key()].concat();
        Ok(Box::new(Pending {
            ml_kem,
            x25519,
            share,
            reuse_x25519: self.reuse_x25519,
        }))
    }

    fn start_and_complete(&self, peer: &[u8]) -> Result<CompletedKeyExchange, Error> {
        let peer: &[u8; ENCAPSULATION_KEY_LEN + X25519_LEN] =
            peer.try_into().map_err(|_| INVALID_SHARE)?;
        let (kem_share, x25519_share) = peer.split_at(ENCAPSULATION_KEY_LEN);
        let x25519 = X25519.start()?;
        let key = EncapsulationKey::new_from_slice(kem_share).map_err(|_| INVALID_SHARE)?;
        let x25519_public = x25519.pub_key().to_vec();
        let classical = x25519.complete(x25519_share)?;
        let (ciphertext, post_quantum) = key.encapsulate();
        let post_quantum = Zeroizing::new(post_quantum);
        Ok(CompletedKeyExchange {
            group: self.name(),
            pub_key: [ciphertext.as_slice(), x25519_public.as_slice()].concat(),
            secret: SharedSecret::from(
                [post_quantum.as_slice(), classical.secret_bytes()].concat(),
            ),
        })
    }

    fn name(&self) -> NamedGroup {
        NamedGroup::X25519MLKEM768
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
    reuse_x25519: bool,
}

impl ActiveKeyExchange for Pending {
    fn complete(self: Box<Self>, peer: &[u8]) -> Result<SharedSecret, Error> {
        let peer: &[u8; CIPHERTEXT_LEN + X25519_LEN] =
            peer.try_into().map_err(|_| INVALID_SHARE)?;
        let (ciphertext, x25519_share) = peer.split_at(CIPHERTEXT_LEN);
        let ciphertext: &Ciphertext = ciphertext.try_into().map_err(|_| INVALID_SHARE)?;
        let classical = self.x25519.complete(x25519_share)?;
        let post_quantum = Zeroizing::new(self.ml_kem.decapsulate(ciphertext));
        Ok(SharedSecret::from(
            [post_quantum.as_slice(), classical.secret_bytes()].concat(),
        ))
    }

    fn pub_key(&self) -> &[u8] {
        &self.share
    }

    fn group(&self) -> NamedGroup {
        NamedGroup::X25519MLKEM768
    }

    fn hybrid_component(&self) -> Option<(NamedGroup, &[u8])> {
        self.reuse_x25519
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
        let client = X25519_MLKEM768.start().unwrap();
        let malformed = &client.pub_key()[..client.pub_key().len() - 1];
        assert!(X25519_MLKEM768.start_and_complete(malformed).is_err());
        let server = X25519_MLKEM768
            .start_and_complete(client.pub_key())
            .unwrap();
        let secret = client.complete(&server.pub_key).unwrap();
        assert_eq!(secret.secret_bytes(), server.secret.secret_bytes());
        assert_eq!(secret.secret_bytes().len(), 64);

        let client = X25519_MLKEM768.start().unwrap();
        let mut server = X25519_MLKEM768
            .start_and_complete(client.pub_key())
            .unwrap();
        server.pub_key[CIPHERTEXT_LEN..].fill(0);
        assert!(client.complete(&server.pub_key).is_err());
    }
}
