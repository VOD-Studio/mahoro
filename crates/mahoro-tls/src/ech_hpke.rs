//! Adapts RustCrypto HPKE KEMs with runtime-dispatched RFC 9180 Base-mode KDF/AEAD
//! to the rustls ECH backends while retaining the ring TLS provider.

use std::fmt;

use hkdf::HkdfExtract;
use hkdf::hmac::EagerHash;
use hpke::kem::{
    DhP256HkdfSha256, DhP384HkdfSha384, DhP521HkdfSha512, Kem, MlKem768, MlKem768P256, MlKem1024,
    MlKem1024P384, X25519HkdfSha256, XWing,
};
use hpke::{Deserializable, HpkeError, Serializable};
use ring::aead::{
    AES_128_GCM, AES_256_GCM, Aad, CHACHA20_POLY1305, LessSafeKey, Nonce, UnboundKey,
};
use sha2::digest::{Digest, OutputSizeUser};
use sha2::{Sha256, Sha384, Sha512};
use shake::{ExtendableOutput, Shake128, Shake256, Update, XofReader};
use zeroize::Zeroizing;

const VERSION_LABEL: &[u8] = b"HPKE-v1";
const MODE_BASE: u8 = 0x00;

#[derive(Clone, Copy, Debug)]
enum KemId {
    X25519,
    P256,
    P384,
    P521,
    MlKem768,
    MlKem1024,
    XWing,
    MlKem768P256,
    MlKem1024P384,
}

#[derive(Clone, Copy, Debug)]
enum KdfId {
    HkdfSha256,
    HkdfSha384,
    HkdfSha512,
    Shake128,
    Shake256,
}

#[derive(Clone, Copy, Debug)]
enum AeadId {
    AesGcm128,
    AesGcm256,
    ChaCha20Poly1305,
}

impl KemId {
    const ALL: [Self; 9] = [
        Self::X25519,
        Self::P256,
        Self::P384,
        Self::P521,
        Self::MlKem768,
        Self::MlKem1024,
        Self::XWing,
        Self::MlKem768P256,
        Self::MlKem1024P384,
    ];

    const fn id(self) -> u16 {
        match self {
            Self::X25519 => X25519HkdfSha256::KEM_ID,
            Self::P256 => DhP256HkdfSha256::KEM_ID,
            Self::P384 => DhP384HkdfSha384::KEM_ID,
            Self::P521 => DhP521HkdfSha512::KEM_ID,
            Self::MlKem768 => MlKem768::KEM_ID,
            Self::MlKem1024 => MlKem1024::KEM_ID,
            Self::XWing => XWing::KEM_ID,
            Self::MlKem768P256 => MlKem768P256::KEM_ID,
            Self::MlKem1024P384 => MlKem1024P384::KEM_ID,
        }
    }

    fn encap(self, public_key: &[u8]) -> Result<(Vec<u8>, Zeroizing<Vec<u8>>), HpkeError> {
        fn run<D: Kem>(public_key: &[u8]) -> Result<(Vec<u8>, Zeroizing<Vec<u8>>), HpkeError> {
            let pk = D::PublicKey::from_bytes(public_key)?;
            let (shared_secret, encapped) = D::encap(&pk, None)?;
            Ok((
                encapped.to_bytes().to_vec(),
                Zeroizing::new(shared_secret.0.to_vec()),
            ))
        }
        match self {
            Self::X25519 => run::<X25519HkdfSha256>(public_key),
            Self::P256 => run::<DhP256HkdfSha256>(public_key),
            Self::P384 => run::<DhP384HkdfSha384>(public_key),
            Self::P521 => run::<DhP521HkdfSha512>(public_key),
            Self::MlKem768 => run::<MlKem768>(public_key),
            Self::MlKem1024 => run::<MlKem1024>(public_key),
            Self::XWing => run::<XWing>(public_key),
            Self::MlKem768P256 => run::<MlKem768P256>(public_key),
            Self::MlKem1024P384 => run::<MlKem1024P384>(public_key),
        }
    }

    fn decap(
        self,
        private_key: &[u8],
        encapsulated: &[u8],
    ) -> Result<Zeroizing<Vec<u8>>, HpkeError> {
        fn run<D: Kem>(
            private_key: &[u8],
            encapsulated: &[u8],
        ) -> Result<Zeroizing<Vec<u8>>, HpkeError> {
            let enc = D::EncappedKey::from_bytes(encapsulated)?;
            let sk = D::PrivateKey::from_bytes(private_key)?;
            let shared_secret = D::decap(&sk, None, &enc)?;
            Ok(Zeroizing::new(shared_secret.0.to_vec()))
        }
        match self {
            Self::X25519 => run::<X25519HkdfSha256>(private_key, encapsulated),
            Self::P256 => run::<DhP256HkdfSha256>(private_key, encapsulated),
            Self::P384 => run::<DhP384HkdfSha384>(private_key, encapsulated),
            Self::P521 => run::<DhP521HkdfSha512>(private_key, encapsulated),
            Self::MlKem768 => run::<MlKem768>(private_key, encapsulated),
            Self::MlKem1024 => run::<MlKem1024>(private_key, encapsulated),
            Self::XWing => run::<XWing>(private_key, encapsulated),
            Self::MlKem768P256 => run::<MlKem768P256>(private_key, encapsulated),
            Self::MlKem1024P384 => run::<MlKem1024P384>(private_key, encapsulated),
        }
    }

    fn gen_keypair(self) -> (Vec<u8>, Vec<u8>) {
        fn run<D: Kem>() -> (Vec<u8>, Vec<u8>) {
            let (private, public) = D::gen_keypair();
            (public.to_bytes().to_vec(), private.to_bytes().to_vec())
        }
        match self {
            Self::X25519 => run::<X25519HkdfSha256>(),
            Self::P256 => run::<DhP256HkdfSha256>(),
            Self::P384 => run::<DhP384HkdfSha384>(),
            Self::P521 => run::<DhP521HkdfSha512>(),
            Self::MlKem768 => run::<MlKem768>(),
            Self::MlKem1024 => run::<MlKem1024>(),
            Self::XWing => run::<XWing>(),
            Self::MlKem768P256 => run::<MlKem768P256>(),
            Self::MlKem1024P384 => run::<MlKem1024P384>(),
        }
    }
}

impl KdfId {
    const ALL: [Self; 5] = [
        Self::HkdfSha256,
        Self::HkdfSha384,
        Self::HkdfSha512,
        Self::Shake128,
        Self::Shake256,
    ];

    const fn id(self) -> u16 {
        match self {
            Self::HkdfSha256 => 0x0001,
            Self::HkdfSha384 => 0x0002,
            Self::HkdfSha512 => 0x0003,
            Self::Shake128 => 0x0010,
            Self::Shake256 => 0x0011,
        }
    }

    fn key_schedule_base(
        self,
        suite_id: &[u8; 10],
        shared_secret: &[u8],
        info: &[u8],
        key: &mut [u8],
        base_nonce: &mut [u8; 12],
    ) {
        match self {
            Self::HkdfSha256 => {
                two_stage_base::<Sha256>(suite_id, shared_secret, info, key, base_nonce)
            }
            Self::HkdfSha384 => {
                two_stage_base::<Sha384>(suite_id, shared_secret, info, key, base_nonce)
            }
            Self::HkdfSha512 => {
                two_stage_base::<Sha512>(suite_id, shared_secret, info, key, base_nonce)
            }
            Self::Shake128 => {
                one_stage_base::<Shake128>(suite_id, shared_secret, info, key, base_nonce, 32)
            }
            Self::Shake256 => {
                one_stage_base::<Shake256>(suite_id, shared_secret, info, key, base_nonce, 64)
            }
        }
    }
}

impl AeadId {
    const ALL: [Self; 3] = [Self::AesGcm128, Self::AesGcm256, Self::ChaCha20Poly1305];

    const fn id(self) -> u16 {
        match self {
            Self::AesGcm128 => 0x0001,
            Self::AesGcm256 => 0x0002,
            Self::ChaCha20Poly1305 => 0x0003,
        }
    }

    const fn key_len(self) -> usize {
        match self {
            Self::AesGcm128 => 16,
            Self::AesGcm256 | Self::ChaCha20Poly1305 => 32,
        }
    }

    fn algorithm(self) -> &'static ring::aead::Algorithm {
        match self {
            Self::AesGcm128 => &AES_128_GCM,
            Self::AesGcm256 => &AES_256_GCM,
            Self::ChaCha20Poly1305 => &CHACHA20_POLY1305,
        }
    }
}

fn two_stage_base<H>(
    suite_id: &[u8; 10],
    shared_secret: &[u8],
    info: &[u8],
    key: &mut [u8],
    base_nonce: &mut [u8; 12],
) where
    H: Clone + Digest + EagerHash,
    <H as EagerHash>::Core: OutputSizeUser,
{
    let labeled_extract = |salt: &[u8], label: &[u8], ikm: &[u8]| {
        let mut ctx = HkdfExtract::<H>::new(Some(salt));
        ctx.input_ikm(VERSION_LABEL);
        ctx.input_ikm(suite_id);
        ctx.input_ikm(label);
        ctx.input_ikm(ikm);
        ctx.finalize()
    };

    let (psk_id_hash, _) = labeled_extract(&[], b"psk_id_hash", &[]);
    let (info_hash, _) = labeled_extract(&[], b"info_hash", info);
    let mut sched_buf = [0u8; 1 + 64 + 64];
    sched_buf[0] = MODE_BASE;
    let hlen = psk_id_hash.len();
    sched_buf[1..1 + hlen].copy_from_slice(psk_id_hash.as_slice());
    sched_buf[1 + hlen..1 + 2 * hlen].copy_from_slice(info_hash.as_slice());
    let sched_context = &sched_buf[..1 + 2 * hlen];

    let (_, secret_ctx) = labeled_extract(shared_secret, b"secret", &[]);
    let expand = |label: &[u8], out: &mut [u8]| {
        let len_be = (out.len() as u16).to_be_bytes();
        secret_ctx
            .expand_multi_info(
                &[&len_be, VERSION_LABEL, suite_id, label, sched_context],
                out,
            )
            .expect("HPKE key/nonce length fits in HKDF-Expand");
    };
    expand(b"key", key);
    expand(b"base_nonce", base_nonce);
}

fn one_stage_base<H: ExtendableOutput + Update + Default>(
    suite_id: &[u8; 10],
    shared_secret: &[u8],
    info: &[u8],
    key: &mut [u8],
    base_nonce: &mut [u8; 12],
    nh: usize,
) {
    let total_len = (key.len() + base_nonce.len() + nh) as u16;
    let label = b"secret";
    let mut h = H::default();
    // secrets = lengthPrefixed(psk="") || lengthPrefixed(shared_secret)
    h.update(&[0u8, 0u8]);
    h.update(&(shared_secret.len() as u16).to_be_bytes());
    h.update(shared_secret);
    // "HPKE-v1" || suite_id || lengthPrefixed("secret") || I2OSP(L, 2)
    h.update(VERSION_LABEL);
    h.update(suite_id);
    h.update(&(label.len() as u16).to_be_bytes());
    h.update(label);
    h.update(&total_len.to_be_bytes());
    // context = mode || lengthPrefixed(psk_id="") || lengthPrefixed(info)
    h.update(&[MODE_BASE, 0u8, 0u8]);
    h.update(&(info.len() as u16).to_be_bytes());
    h.update(info);

    let mut xof = h.finalize_xof();
    xof.read(key);
    xof.read(base_nonce);
}

struct Suite {
    kem: KemId,
    kdf: KdfId,
    aead: AeadId,
}

impl fmt::Debug for Suite {
    fn fmt(&self, output: &mut fmt::Formatter<'_>) -> fmt::Result {
        output
            .debug_tuple("HPKE")
            .field(&self.kem.id())
            .field(&self.kdf.id())
            .field(&self.aead.id())
            .finish()
    }
}

impl Suite {
    const fn suite_id(&self) -> [u8; 10] {
        let kem = self.kem.id().to_be_bytes();
        let kdf = self.kdf.id().to_be_bytes();
        let aead = self.aead.id().to_be_bytes();
        [
            b'H', b'P', b'K', b'E', kem[0], kem[1], kdf[0], kdf[1], aead[0], aead[1],
        ]
    }

    fn setup_context(&self, shared_secret: &[u8], info: &[u8]) -> Context {
        let suite_id = self.suite_id();
        let key_len = self.aead.key_len();
        let mut key_buf = Zeroizing::new([0u8; 32]);
        let mut base_nonce = Zeroizing::new([0u8; 12]);
        self.kdf.key_schedule_base(
            &suite_id,
            shared_secret,
            info,
            &mut key_buf[..key_len],
            &mut base_nonce,
        );
        let unbound = UnboundKey::new(self.aead.algorithm(), &key_buf[..key_len])
            .expect("HPKE AEAD key length matches algorithm");
        Context {
            key: LessSafeKey::new(unbound),
            base_nonce,
            seq: 0,
        }
    }

    fn new_sealer(&self, info: &[u8], public_key: &[u8]) -> Result<(Vec<u8>, Context), String> {
        check_info(info)?;
        let (encapsulated, shared_secret) = self
            .kem
            .encap(public_key)
            .map_err(|error| format!("ECH HPKE: {error}"))?;
        let context = self.setup_context(&shared_secret, info);
        Ok((encapsulated, context))
    }

    fn new_opener(
        &self,
        encapsulated: &[u8],
        info: &[u8],
        private_key: &[u8],
    ) -> Result<Context, String> {
        check_info(info)?;
        let shared_secret = self
            .kem
            .decap(private_key, encapsulated)
            .map_err(|error| format!("ECH HPKE: {error}"))?;
        Ok(self.setup_context(&shared_secret, info))
    }
}

struct Context {
    key: LessSafeKey,
    base_nonce: Zeroizing<[u8; 12]>,
    seq: u64,
}

impl fmt::Debug for Context {
    fn fmt(&self, output: &mut fmt::Formatter<'_>) -> fmt::Result {
        output.write_str("HPKE context")
    }
}

impl Context {
    fn compute_nonce(&self) -> Nonce {
        let mut nonce = *self.base_nonce;
        let seq = self.seq.to_be_bytes();
        for i in 0..8 {
            nonce[4 + i] ^= seq[i];
        }
        Nonce::assume_unique_for_key(nonce)
    }

    fn seal_msg(&mut self, aad: &[u8], plaintext: &[u8]) -> Result<Vec<u8>, &'static str> {
        let next_seq = self
            .seq
            .checked_add(1)
            .ok_or("ECH HPKE: Message limit reached")?;
        let nonce = self.compute_nonce();
        let mut buf = Vec::with_capacity(plaintext.len() + 16);
        buf.extend_from_slice(plaintext);
        self.key
            .seal_in_place_append_tag(nonce, Aad::from(aad), &mut buf)
            .map_err(|_| "ECH HPKE: Encryption error")?;
        self.seq = next_seq;
        Ok(buf)
    }

    fn open_msg(&mut self, aad: &[u8], ciphertext: &[u8]) -> Result<Vec<u8>, &'static str> {
        let next_seq = self
            .seq
            .checked_add(1)
            .ok_or("ECH HPKE: Message limit reached")?;
        let nonce = self.compute_nonce();
        let mut buf = ciphertext.to_vec();
        let plaintext_len = self
            .key
            .open_in_place(nonce, Aad::from(aad), &mut buf)
            .map_err(|_| "ECH HPKE: Decryption error")?
            .len();
        buf.truncate(plaintext_len);
        self.seq = next_seq;
        Ok(buf)
    }
}

fn check_info(info: &[u8]) -> Result<(), String> {
    // RustCrypto encodes the length of the base-mode key schedule input in two bytes.
    if info.len() > usize::from(u16::MAX) - 5 {
        return Err("ECH configuration is too long for the HPKE key schedule".to_owned());
    }
    Ok(())
}

const SUITE_COUNT: usize = KemId::ALL.len() * KdfId::ALL.len() * AeadId::ALL.len();

const fn build_suites() -> [Suite; SUITE_COUNT] {
    let mut out = [const {
        Suite {
            kem: KemId::X25519,
            kdf: KdfId::HkdfSha256,
            aead: AeadId::AesGcm128,
        }
    }; SUITE_COUNT];
    let mut index = 0;
    let mut ki = 0;
    while ki < KemId::ALL.len() {
        let mut di = 0;
        while di < KdfId::ALL.len() {
            let mut ai = 0;
            while ai < AeadId::ALL.len() {
                out[index] = Suite {
                    kem: KemId::ALL[ki],
                    kdf: KdfId::ALL[di],
                    aead: AeadId::ALL[ai],
                };
                index += 1;
                ai += 1;
            }
            di += 1;
        }
        ki += 1;
    }
    out
}

static ALL_SUITES: [Suite; SUITE_COUNT] = build_suites();

macro_rules! adapt_hpke {
    ($backend:ident) => {
        use $backend::Error;
        use $backend::crypto::hpke::{
            EncapsulatedSecret, Hpke, HpkeOpener, HpkePrivateKey, HpkePublicKey, HpkeSealer,
            HpkeSuite,
        };
        use $backend::internal::msgs::handshake::HpkeSymmetricCipherSuite;

        impl HpkeSealer for Context {
            fn seal(&mut self, aad: &[u8], plaintext: &[u8]) -> Result<Vec<u8>, Error> {
                Context::seal_msg(self, aad, plaintext)
                    .map_err(|err| Error::General(err.to_owned()))
            }
        }

        impl HpkeOpener for Context {
            fn open(&mut self, aad: &[u8], ciphertext: &[u8]) -> Result<Vec<u8>, Error> {
                Context::open_msg(self, aad, ciphertext)
                    .map_err(|err| Error::General(err.to_owned()))
            }
        }

        impl Hpke for Suite {
            fn seal(
                &self,
                info: &[u8],
                aad: &[u8],
                plaintext: &[u8],
                public_key: &HpkePublicKey,
            ) -> Result<(EncapsulatedSecret, Vec<u8>), Error> {
                let (encapsulated, mut context) =
                    <Self as Hpke>::setup_sealer(self, info, public_key)?;
                Ok((encapsulated, context.seal(aad, plaintext)?))
            }

            fn setup_sealer(
                &self,
                info: &[u8],
                public_key: &HpkePublicKey,
            ) -> Result<(EncapsulatedSecret, Box<dyn HpkeSealer>), Error> {
                let (encapsulated, context) = self
                    .new_sealer(info, &public_key.0)
                    .map_err(Error::General)?;
                Ok((EncapsulatedSecret(encapsulated), Box::new(context)))
            }

            fn open(
                &self,
                encapsulated: &EncapsulatedSecret,
                info: &[u8],
                aad: &[u8],
                ciphertext: &[u8],
                private_key: &HpkePrivateKey,
            ) -> Result<Vec<u8>, Error> {
                <Self as Hpke>::setup_opener(self, encapsulated, info, private_key)?
                    .open(aad, ciphertext)
            }

            fn setup_opener(
                &self,
                encapsulated: &EncapsulatedSecret,
                info: &[u8],
                private_key: &HpkePrivateKey,
            ) -> Result<Box<dyn HpkeOpener>, Error> {
                let context = self
                    .new_opener(&encapsulated.0, info, private_key.secret_bytes())
                    .map_err(Error::General)?;
                Ok(Box::new(context))
            }

            fn generate_key_pair(&self) -> Result<(HpkePublicKey, HpkePrivateKey), Error> {
                let (public, private) = self.kem.gen_keypair();
                Ok((HpkePublicKey(public), private.into()))
            }

            fn suite(&self) -> HpkeSuite {
                HpkeSuite {
                    kem: self.kem.id().into(),
                    sym: HpkeSymmetricCipherSuite {
                        kdf_id: self.kdf.id().into(),
                        aead_id: self.aead.id().into(),
                    },
                }
            }
        }

        const fn build_refs() -> [&'static dyn Hpke; SUITE_COUNT] {
            let mut refs: [&'static dyn Hpke; SUITE_COUNT] = [&ALL_SUITES[0]; SUITE_COUNT];
            let mut i = 0;
            while i < SUITE_COUNT {
                refs[i] = &ALL_SUITES[i];
                i += 1;
            }
            refs
        }

        static SUITES: [&'static dyn Hpke; SUITE_COUNT] = build_refs();

        pub(super) fn all_suites() -> &'static [&'static dyn Hpke] {
            &SUITES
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

#[cfg(test)]
mod tests {
    use super::*;
    use hpke::aead::{AesGcm128, AesGcm256, ChaCha20Poly1305};
    use hpke::kdf::{HkdfSha256, HkdfSha384, HkdfSha512, Kdf, KdfShake128, KdfShake256};
    use hpke::{OpModeR, OpModeS};

    fn verify_interop<A: hpke::aead::Aead, K: Kdf, D: Kem>(suite: &Suite) {
        assert_eq!(suite.kem.id(), D::KEM_ID);
        assert_eq!(suite.kdf.id(), K::KDF_ID);
        assert_eq!(suite.aead.id(), A::AEAD_ID);

        let info = b"tls ech\0test-config";
        let aad1 = b"aad-msg-0";
        let aad2 = b"aad-msg-1";
        let pt1 = b"hello ech message 0";
        let pt2 = b"hello ech message 1 with longer payload";

        // Direction 1: our sealer -> reference hpke crate receiver.
        let (pk, sk) = <Suite as rustls::crypto::hpke::Hpke>::generate_key_pair(suite).unwrap();
        let (enc, mut our_sealer) =
            <Suite as rustls::crypto::hpke::Hpke>::setup_sealer(suite, info, &pk).unwrap();
        let ct1 = our_sealer.seal(aad1, pt1).unwrap();
        let ct2 = our_sealer.seal(aad2, pt2).unwrap();

        let ref_sk = D::PrivateKey::from_bytes(sk.secret_bytes()).unwrap();
        let ref_enc = D::EncappedKey::from_bytes(&enc.0).unwrap();
        let mut ref_receiver =
            hpke::setup_receiver::<A, K, D>(&OpModeR::Base, &ref_sk, &ref_enc, info).unwrap();
        assert_eq!(ref_receiver.open(&ct1, aad1).unwrap(), pt1);
        assert_eq!(ref_receiver.open(&ct2, aad2).unwrap(), pt2);

        // Direction 2: reference hpke crate sender -> our opener.
        let ref_pk = D::PublicKey::from_bytes(&pk.0).unwrap();
        let (ref_enc2, mut ref_sender) =
            hpke::setup_sender::<A, K, D>(&OpModeS::Base, &ref_pk, info).unwrap();
        let ct3 = ref_sender.seal(pt1, aad1).unwrap();
        let ct4 = ref_sender.seal(pt2, aad2).unwrap();

        let mut our_opener = <Suite as rustls::crypto::hpke::Hpke>::setup_opener(
            suite,
            &rustls::crypto::hpke::EncapsulatedSecret(ref_enc2.to_bytes().to_vec()),
            info,
            &sk,
        )
        .unwrap();
        assert_eq!(our_opener.open(aad1, &ct3).unwrap(), pt1);
        assert_eq!(our_opener.open(aad2, &ct4).unwrap(), pt2);
        assert!(our_opener.open(b"wrong-aad", &ct4).is_err());
    }

    #[test]
    fn runtime_hpke_matches_reference_crate_across_all_kems_kdfs_and_aeads() {
        assert_eq!(all_suites().len(), 135);
        assert_eq!(shaped_suites().len(), 135);
        assert_eq!(quic_suites().len(), 135);

        let find = |kem: u16, kdf: u16, aead: u16| -> &Suite {
            ALL_SUITES
                .iter()
                .find(|s| s.kem.id() == kem && s.kdf.id() == kdf && s.aead.id() == aead)
                .expect("suite present")
        };

        // Cover every KEM, every KDF (two-stage HKDF + one-stage SHAKE), and every AEAD.
        verify_interop::<AesGcm128, HkdfSha256, X25519HkdfSha256>(find(0x0020, 0x0001, 0x0001));
        verify_interop::<AesGcm256, HkdfSha384, DhP256HkdfSha256>(find(0x0010, 0x0002, 0x0002));
        verify_interop::<ChaCha20Poly1305, HkdfSha512, DhP384HkdfSha384>(find(
            0x0011, 0x0003, 0x0003,
        ));
        verify_interop::<AesGcm128, KdfShake128, DhP521HkdfSha512>(find(0x0012, 0x0010, 0x0001));
        verify_interop::<AesGcm256, KdfShake256, MlKem768>(find(0x0041, 0x0011, 0x0002));
        verify_interop::<ChaCha20Poly1305, HkdfSha256, MlKem1024>(find(0x0042, 0x0001, 0x0003));
        verify_interop::<AesGcm128, HkdfSha384, XWing>(find(0x647a, 0x0002, 0x0001));
        verify_interop::<AesGcm256, KdfShake128, MlKem768P256>(find(0x0050, 0x0010, 0x0002));
        verify_interop::<ChaCha20Poly1305, KdfShake256, MlKem1024P384>(find(
            0x0051, 0x0011, 0x0003,
        ));
    }
}
