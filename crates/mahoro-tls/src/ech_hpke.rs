//! Adapts RustCrypto HPKE to the rustls ECH client while retaining the ring TLS provider.

use std::fmt;
use std::marker::PhantomData;

use hpke::aead::{Aead, AeadCtxR, AeadCtxS, AesGcm128, AesGcm256, ChaCha20Poly1305};
use hpke::kdf::{HkdfSha256, HkdfSha384, HkdfSha512, Kdf, KdfShake128, KdfShake256};
use hpke::kem::{
    DhP256HkdfSha256, DhP384HkdfSha384, DhP521HkdfSha512, Kem, MlKem768, MlKem768P256, MlKem1024,
    MlKem1024P384, X25519HkdfSha256, XWing,
};
use hpke::{Deserializable, OpModeR, OpModeS, Serializable};
struct Suite<A, K, D>(
    PhantomData<fn() -> A>,
    PhantomData<fn() -> K>,
    PhantomData<fn() -> D>,
);

impl<A, K, D> Suite<A, K, D> {
    const INSTANCE: Self = Self(PhantomData, PhantomData, PhantomData);
}

impl<A: Aead, K: Kdf, D: Kem> fmt::Debug for Suite<A, K, D> {
    fn fmt(&self, output: &mut fmt::Formatter<'_>) -> fmt::Result {
        output
            .debug_tuple("HPKE")
            .field(&D::KEM_ID)
            .field(&K::KDF_ID)
            .field(&A::AEAD_ID)
            .finish()
    }
}

struct Sealer<A: Aead, K: Kdf, D: Kem>(AeadCtxS<A, K, D>);
struct Opener<A: Aead, K: Kdf, D: Kem>(AeadCtxR<A, K, D>);

impl<A: Aead, K: Kdf, D: Kem> fmt::Debug for Sealer<A, K, D> {
    fn fmt(&self, output: &mut fmt::Formatter<'_>) -> fmt::Result {
        output.write_str("HPKE sealer")
    }
}

impl<A: Aead, K: Kdf, D: Kem> fmt::Debug for Opener<A, K, D> {
    fn fmt(&self, output: &mut fmt::Formatter<'_>) -> fmt::Result {
        output.write_str("HPKE opener")
    }
}

macro_rules! suites {
    ($kem:ty; $($kdf:ty),+) => {
        [$(
            &Suite::<AesGcm128, $kdf, $kem>::INSTANCE,
            &Suite::<AesGcm256, $kdf, $kem>::INSTANCE,
            &Suite::<ChaCha20Poly1305, $kdf, $kem>::INSTANCE,
        )+]
    };
    ($kem:ty) => {
        suites!($kem; HkdfSha256, HkdfSha384, HkdfSha512, KdfShake128, KdfShake256)
    };
}

macro_rules! adapt_hpke {
    ($backend:ident) => {
        use $backend::Error;
        use $backend::crypto::hpke::{
            EncapsulatedSecret, Hpke, HpkeOpener, HpkePrivateKey, HpkePublicKey, HpkeSealer,
            HpkeSuite,
        };
        use $backend::internal::msgs::handshake::HpkeSymmetricCipherSuite;

        impl<A: Aead + 'static, K: Kdf + 'static, D: Kem + 'static> HpkeSealer for Sealer<A, K, D>
        where
            AeadCtxS<A, K, D>: Send + Sync,
        {
            fn seal(&mut self, aad: &[u8], plaintext: &[u8]) -> Result<Vec<u8>, Error> {
                self.0.seal(plaintext, aad).map_err(hpke_error)
            }
        }

        impl<A: Aead + 'static, K: Kdf + 'static, D: Kem + 'static> HpkeOpener for Opener<A, K, D>
        where
            AeadCtxR<A, K, D>: Send + Sync,
        {
            fn open(&mut self, aad: &[u8], ciphertext: &[u8]) -> Result<Vec<u8>, Error> {
                self.0.open(ciphertext, aad).map_err(hpke_error)
            }
        }

        impl<A: Aead + 'static, K: Kdf + 'static, D: Kem + 'static> Hpke for Suite<A, K, D>
        where
            AeadCtxS<A, K, D>: Send + Sync,
            AeadCtxR<A, K, D>: Send + Sync,
        {
            fn seal(
                &self,
                info: &[u8],
                aad: &[u8],
                plaintext: &[u8],
                public_key: &HpkePublicKey,
            ) -> Result<(EncapsulatedSecret, Vec<u8>), Error> {
                let (encapsulated, mut context) = self.setup_sealer(info, public_key)?;
                Ok((encapsulated, context.seal(aad, plaintext)?))
            }

            fn setup_sealer(
                &self,
                info: &[u8],
                public_key: &HpkePublicKey,
            ) -> Result<(EncapsulatedSecret, Box<dyn HpkeSealer>), Error> {
                check_info(info)?;
                let public_key = D::PublicKey::from_bytes(&public_key.0).map_err(hpke_error)?;
                let (encapsulated, context) =
                    hpke::setup_sender::<A, K, D>(&OpModeS::Base, &public_key, info)
                        .map_err(hpke_error)?;
                Ok((
                    EncapsulatedSecret(encapsulated.to_bytes().to_vec()),
                    Box::new(Sealer(context)),
                ))
            }

            fn open(
                &self,
                encapsulated: &EncapsulatedSecret,
                info: &[u8],
                aad: &[u8],
                ciphertext: &[u8],
                private_key: &HpkePrivateKey,
            ) -> Result<Vec<u8>, Error> {
                self.setup_opener(encapsulated, info, private_key)?
                    .open(aad, ciphertext)
            }

            fn setup_opener(
                &self,
                encapsulated: &EncapsulatedSecret,
                info: &[u8],
                private_key: &HpkePrivateKey,
            ) -> Result<Box<dyn HpkeOpener>, Error> {
                check_info(info)?;
                let encapsulated =
                    D::EncappedKey::from_bytes(&encapsulated.0).map_err(hpke_error)?;
                let private_key =
                    D::PrivateKey::from_bytes(private_key.secret_bytes()).map_err(hpke_error)?;
                let context = hpke::setup_receiver::<A, K, D>(
                    &OpModeR::Base,
                    &private_key,
                    &encapsulated,
                    info,
                )
                .map_err(hpke_error)?;
                Ok(Box::new(Opener(context)))
            }

            fn generate_key_pair(&self) -> Result<(HpkePublicKey, HpkePrivateKey), Error> {
                let (private, public) = D::gen_keypair();
                Ok((
                    HpkePublicKey(public.to_bytes().to_vec()),
                    private.to_bytes().to_vec().into(),
                ))
            }

            fn suite(&self) -> HpkeSuite {
                HpkeSuite {
                    kem: D::KEM_ID.into(),
                    sym: HpkeSymmetricCipherSuite {
                        kdf_id: K::KDF_ID.into(),
                        aead_id: A::AEAD_ID.into(),
                    },
                }
            }
        }

        fn hpke_error(error: hpke::HpkeError) -> Error {
            Error::General(format!("ECH HPKE: {error}"))
        }

        fn check_info(info: &[u8]) -> Result<(), Error> {
            // RustCrypto encodes the length of the base-mode key schedule input in two bytes.
            if info.len() > usize::from(u16::MAX) - 5 {
                return Err(Error::General(
                    "ECH configuration is too long for the HPKE key schedule".into(),
                ));
            }
            Ok(())
        }

        static SUITES: [[&dyn Hpke; 15]; 9] = [
            suites!(X25519HkdfSha256),
            suites!(DhP256HkdfSha256),
            suites!(DhP384HkdfSha384),
            suites!(DhP521HkdfSha512),
            suites!(MlKem768),
            suites!(MlKem1024),
            suites!(XWing),
            suites!(MlKem768P256),
            suites!(MlKem1024P384),
        ];

        pub(super) fn all_suites() -> &'static [&'static dyn Hpke] {
            SUITES.as_flattened()
        }
    };
}

mod standard {
    use super::*;

    adapt_hpke!(rustls);
}

mod shaped {
    use super::*;

    adapt_hpke!(rustls_shaped);
}

mod quic {
    use super::*;

    adapt_hpke!(rustls_jls);
}

pub(crate) fn all_suites() -> &'static [&'static dyn rustls::crypto::hpke::Hpke] {
    standard::all_suites()
}

pub(crate) fn shaped_suites() -> &'static [&'static dyn rustls_shaped::crypto::hpke::Hpke] {
    shaped::all_suites()
}

pub(crate) fn quic_suites() -> &'static [&'static dyn rustls_jls::crypto::hpke::Hpke] {
    quic::all_suites()
}
