//! NIST P-521 ECDHE for browser profiles that advertise the group.

use p521::ecdh::EphemeralSecret;
use p521::elliptic_curve::{Generate, sec1::ToSec1Point};
use p521::{PublicKey, Sec1Point};
use rustls_shaped::crypto::{ActiveKeyExchange, SharedSecret, SupportedKxGroup};
use rustls_shaped::ffdhe_groups::FfdheGroup;
use rustls_shaped::{Error, NamedGroup, PeerMisbehaved};

pub(crate) static GROUP: &dyn SupportedKxGroup = &P521;

#[derive(Debug)]
struct P521;

impl SupportedKxGroup for P521 {
    fn start(&self) -> Result<Box<dyn ActiveKeyExchange>, Error> {
        let secret = EphemeralSecret::try_generate_from_rng(&mut getrandom::SysRng)
            .map_err(|_| Error::FailedToGetRandomBytes)?;
        let public_key = secret.public_key().to_sec1_point(false);
        Ok(Box::new(Exchange { secret, public_key }))
    }

    fn name(&self) -> NamedGroup {
        NamedGroup::secp521r1
    }

    fn ffdhe_group(&self) -> Option<FfdheGroup<'static>> {
        None
    }
}

struct Exchange {
    secret: EphemeralSecret,
    public_key: Sec1Point,
}

impl ActiveKeyExchange for Exchange {
    fn complete(self: Box<Self>, peer: &[u8]) -> Result<SharedSecret, Error> {
        // TLS uses SEC1 uncompressed points for this group.
        if peer.first() != Some(&0x04) {
            return Err(PeerMisbehaved::InvalidKeyShare.into());
        }
        let peer = PublicKey::from_sec1_bytes(peer).map_err(|_| PeerMisbehaved::InvalidKeyShare)?;
        let shared = self.secret.diffie_hellman(&peer);
        Ok(SharedSecret::from(shared.raw_secret_bytes().as_slice()))
    }

    fn pub_key(&self) -> &[u8] {
        self.public_key.as_bytes()
    }

    fn group(&self) -> NamedGroup {
        NamedGroup::secp521r1
    }

    fn ffdhe_group(&self) -> Option<FfdheGroup<'static>> {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::GROUP;

    #[test]
    fn fixed_width_secret_and_uncompressed_points() {
        let client = GROUP.start().unwrap();
        let peer = GROUP.start_and_complete(client.pub_key()).unwrap();
        assert_eq!(client.pub_key().len(), 133);
        assert_eq!(client.pub_key()[0], 0x04);
        let shared = client.complete(&peer.pub_key).unwrap();
        assert_eq!(shared.secret_bytes(), peer.secret.secret_bytes());
        assert_eq!(shared.secret_bytes().len(), 66);

        let client = GROUP.start().unwrap();
        let mut point = peer.pub_key;
        point[1..].fill(0);
        assert!(client.complete(&point).is_err());
    }
}
