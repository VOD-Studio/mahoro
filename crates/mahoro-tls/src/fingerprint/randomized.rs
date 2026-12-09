//! The process-scoped, seeded uTLS randomized fingerprint used by Mihomo.

use std::sync::{Arc, OnceLock};

use hkdf::SimpleHkdf;
use rustls_shaped::client::{
    CapturesServerHello, ClientHelloAdvertisedCipherSuites, ClientHelloAdvertisedSupportedGroups,
    ClientHelloAdvertisedSupportedVersions, ClientHelloAlpnProtocols, ClientHelloContext,
    ClientHelloCustomizer, ClientHelloExactExtension, ClientHelloExactExtensions,
    ClientHelloExtensionOrder, ClientHelloExtensionPlan, ClientHelloForcedExtensions,
    ClientHelloKeySharePlan, ClientHelloPaddingPlan, ClientHelloPlan,
};
use rustls_shaped::crypto::CryptoProvider;
use rustls_shaped::{CipherSuite, Error, NamedGroup, ProtocolVersion};
use sha3::Sha3_256;
use shake::{ExtendableOutput, Shake256, Shake256Reader, Update, XofReader};

use super::{
    ALPS, CERT_SIGNATURES, EXTENDED_MASTER_SECRET, PADDING, STANDARD_EXTENSION_ORDER,
    SUPPORTED_VERSIONS, raw_p256_share, signature_list,
};

const SNI: u16 = 0;
const STATUS: u16 = 5;
const GROUPS: u16 = 10;
const POINTS: u16 = 11;
const SIGNATURES: u16 = 13;
const ALPN: u16 = 16;
const SCT: u16 = 18;
const SESSION_TICKET: u16 = 35;
const CERTIFICATE_SIGNATURES: u16 = 50;
const KEY_SHARE: u16 = 51;
const RENEGOTIATION: u16 = 65281;

// The pinned uTLS cipher table order and its pre-TLS 1.2 flags are inputs
// to the seed algorithm, including suites that the TLS provider cannot use.
const CIPHERS: &[(u16, bool)] = &[
    (0xcca8, false),
    (0xcca9, false),
    (0xc02f, false),
    (0xc02b, false),
    (0xc030, false),
    (0xc02c, false),
    (0xc027, false),
    (0xc013, true),
    (0xc023, false),
    (0xc009, true),
    (0xc014, true),
    (0xc00a, true),
    (0x009c, false),
    (0x009d, false),
    (0x003c, false),
    (0x002f, true),
    (0x0035, true),
    (0xc012, true),
    (0x000a, true),
    (0x0005, true),
    (0xc011, true),
    (0xc007, true),
];

#[derive(Clone, Debug)]
pub(super) struct Randomized {
    suites: Vec<CipherSuite>,
    signatures: Vec<u16>,
    groups: Vec<NamedGroup>,
    shares: Vec<NamedGroup>,
    versions: Vec<ProtocolVersion>,
    extensions: Vec<u16>,
}

impl Randomized {
    pub(super) fn configure_shadow_tls_v2(&mut self, http1_only: bool) {
        self.groups
            .retain(|&group| group != NamedGroup::X25519MLKEM768);
        self.shares
            .retain(|&group| group != NamedGroup::X25519MLKEM768);
        if http1_only && !self.extensions.contains(&ALPN) {
            self.extensions.push(ALPN);
        }
    }

    pub(super) fn configure_shadow_tls_v3(&mut self, has_configured_alpn: bool) {
        // The session ID hook serializes the resolved hello through Go's standard encoder.
        // This drops padding and ALPS and restores extensions from the base ClientHello.
        let has_alpn = has_configured_alpn || self.extensions.contains(&ALPN);
        self.extensions = STANDARD_EXTENSION_ORDER
            .iter()
            .copied()
            .filter(|&kind| kind != ALPN || has_alpn)
            .collect();
    }

    pub(super) fn configure_jls_alpn(&mut self, alpn: &[String]) {
        if !alpn.iter().any(|protocol| protocol == "h2") {
            self.extensions.retain(|extension| *extension != ALPS);
        }
        if alpn.is_empty() {
            self.extensions.retain(|extension| *extension != ALPN);
        } else if !self.extensions.contains(&ALPN) {
            self.extensions.push(ALPN);
        }
    }

    pub(super) fn process() -> Result<Arc<Self>, Error> {
        static PROFILE: OnceLock<Result<Arc<Randomized>, Error>> = OnceLock::new();
        PROFILE
            .get_or_init(|| {
                let mut seed = [0; 32];
                getrandom::fill(&mut seed).map_err(|_| Error::FailedToGetRandomBytes)?;
                Self::with_seed(&seed).map(Arc::new)
            })
            .clone()
    }

    pub(super) fn tls13(&self) -> bool {
        !self.versions.is_empty()
    }

    pub(super) fn legacy_tls(&self) -> Option<rustls_shaped::crypto::tls12::LegacyClientConfig> {
        crate::legacy_tls::config(
            self.versions.is_empty() || self.versions.contains(&ProtocolVersion::TLSv1_0),
            self.versions.is_empty() || self.versions.contains(&ProtocolVersion::TLSv1_1),
        )
    }

    pub(super) fn configure_groups(&self, provider: &mut CryptoProvider) {
        if self.groups.contains(&NamedGroup::X25519MLKEM768)
            || self.shares.contains(&NamedGroup::X25519MLKEM768)
        {
            provider.kx_groups.push(crate::kem::X25519_MLKEM768);
        }
        if self.groups.contains(&NamedGroup::secp521r1) {
            provider.kx_groups.push(crate::p521_kx::GROUP);
        }
    }

    fn with_seed(seed: &[u8; 32]) -> Result<Self, Error> {
        use NamedGroup::{X25519, X25519MLKEM768, secp256r1, secp384r1, secp521r1};
        use ProtocolVersion::{TLSv1_0, TLSv1_1, TLSv1_2, TLSv1_3};

        let mut rng = SeedStream::new(seed);
        let with_alpn = rng.coin(0.7);
        let mut ciphers: Vec<_> = CIPHERS.iter().zip(rng.permutation(CIPHERS.len())).collect();
        ciphers.sort_unstable_by_key(|&((_, obsolete), rank)| (*obsolete, rank));
        let mut suites = Vec::with_capacity(ciphers.len() + 3);
        let mut versions = Vec::new();
        let tls13 = rng.coin(1.0);
        if tls13 {
            let minimum = rng.intn(2);
            versions.extend([TLSv1_3, TLSv1_2]);
            if minimum == 0 {
                versions.extend([TLSv1_1, TLSv1_0]);
            }
            let mut tls13_ciphers = [0x1301, 0x1302, 0x1303];
            rng.shuffle(&mut tls13_ciphers);
            suites.extend(tls13_ciphers);
        }
        suites.extend(ciphers.into_iter().filter_map(|(&(suite, _), _)| {
            (!tls13 || !matches!(suite, 0x0005 | 0xc011 | 0xc007)).then_some(suite)
        }));
        let length = suites.len() as f64;
        let mut index = 1;
        while index < suites.len() {
            if rng.coin(0.4 * index as f64 / length) {
                suites.remove(index);
            } else {
                index += 1;
            }
        }

        let mut signatures = vec![0x0403, 0x0401, 0x0503, 0x0501, 0x0201, 0x0601];
        if rng.coin(0.63) {
            signatures.push(0x0203);
        }
        if rng.coin(0.59) {
            signatures.push(0x0603);
        }
        if rng.coin(0.51) || tls13 {
            signatures.push(0x0804);
            if rng.coin(0.9) {
                signatures.extend([0x0805, 0x0806]);
            }
        }
        rng.shuffle(&mut signatures);

        let mut groups = Vec::new();
        if rng.coin(0.71) && tls13 {
            groups.push(X25519MLKEM768);
        }
        if rng.coin(0.71) || tls13 {
            groups.push(X25519);
        }
        groups.extend([secp256r1, secp384r1]);
        if rng.coin(0.46) {
            groups.push(secp521r1);
        }

        let mut extensions = vec![SNI, SESSION_TICKET, SIGNATURES, POINTS, GROUPS];
        if with_alpn {
            extensions.push(ALPN);
        }
        if rng.coin(0.62) || tls13 {
            extensions.push(PADDING);
        }
        for (extension, weight) in [
            (STATUS, 0.74),
            (SCT, 0.46),
            (RENEGOTIATION, 0.75),
            (EXTENDED_MASTER_SECRET, 0.77),
        ] {
            if rng.coin(weight) {
                extensions.push(extension);
            }
        }
        let mut shares = Vec::new();
        if tls13 {
            // A zero first-share weight still consumes a draw in uTLS.
            rng.int63();
            shares.push(X25519);
            if rng.coin(0.50) {
                shares.push(secp256r1);
            }
            if rng.coin(0.50) {
                shares.insert(0, X25519MLKEM768);
            }
            extensions.extend([KEY_SHARE, super::PSK_KEY_EXCHANGE_MODES, SUPPORTED_VERSIONS]);
            if with_alpn {
                let mut salted = [0; 32];
                SimpleHkdf::<Sha3_256>::new(Some(b"ALPS"), seed)
                    .expand(&[], &mut salted)
                    .map_err(|_| Error::General("failed to derive randomized ALPS seed".into()))?;
                if SeedStream::new(&salted).coin(0.33) {
                    extensions.push(ALPS);
                }
            }
        }
        rng.shuffle(&mut extensions);
        Ok(Self {
            suites: suites.into_iter().map(CipherSuite::from).collect(),
            signatures,
            groups,
            shares,
            versions,
            extensions,
        })
    }
}

impl ClientHelloCustomizer for Randomized {
    fn build_client_hello_plan(
        &self,
        context: ClientHelloContext<'_>,
    ) -> Result<Option<ClientHelloPlan>, Error> {
        let has = |extension| self.extensions.contains(&extension);
        let protocols = match (has(ALPN), context.alpn_protocols) {
            (false, _) => Vec::new(),
            (true, []) => vec![b"h2".to_vec(), b"http/1.1".to_vec()],
            (true, configured) => configured.to_vec(),
        };
        let mut forced = ClientHelloForcedExtensions::new().with_session_ticket_request();
        if has(SCT) {
            forced = forced.with_signed_certificate_timestamp_empty();
        }
        if has(RENEGOTIATION) {
            forced = forced.with_renegotiation_info_empty();
        }
        let mut exact = vec![ClientHelloExactExtension::new(
            SIGNATURES,
            signature_list(&self.signatures),
        )?];
        if has(CERTIFICATE_SIGNATURES) {
            exact.push(ClientHelloExactExtension::new(
                CERTIFICATE_SIGNATURES,
                signature_list(CERT_SIGNATURES),
            )?);
        }
        if has(ALPS) {
            exact.push(ClientHelloExactExtension::new(
                ALPS,
                b"\x00\x03\x02h2".to_vec(),
            )?);
        }
        let disabled = [STATUS, EXTENDED_MASTER_SECRET, SUPPORTED_VERSIONS]
            .into_iter()
            .filter(|&extension| !has(extension))
            .collect::<Vec<_>>();
        let mut plan = ClientHelloPlan::new()
            .with_advertised_cipher_suites(ClientHelloAdvertisedCipherSuites::try_from(
                self.suites.clone(),
            )?)
            .with_advertised_supported_groups(ClientHelloAdvertisedSupportedGroups::try_from(
                self.groups.clone(),
            )?)
            .with_alpn_protocols(ClientHelloAlpnProtocols::try_from(protocols)?)
            .with_extension_order(ClientHelloExtensionOrder::try_from(
                self.extensions.clone(),
            )?)
            .with_extensions(ClientHelloExtensionPlan::try_from(disabled)?)
            .with_exact_extensions(ClientHelloExactExtensions::try_from(exact)?)
            .with_forced_extensions(forced);
        if self.tls13() {
            let mut shares = self.shares.clone();
            if has(CERTIFICATE_SIGNATURES) {
                // This is ShadowTLS v3's standard-encoded randomized profile. uTLS keeps
                // only the first classical private key, so P-256 is advertised but unusable.
                if shares.contains(&NamedGroup::secp256r1) {
                    shares.retain(|&group| group != NamedGroup::secp256r1);
                    plan = plan.with_raw_key_shares(raw_p256_share(context)?);
                }
                plan = plan.with_server_hello_capture(Arc::new(ShadowTlsV3Retry));
            }
            plan = plan
                .with_advertised_supported_versions(
                    ClientHelloAdvertisedSupportedVersions::try_from(self.versions.clone())?,
                )
                .with_key_share_plan(ClientHelloKeySharePlan::try_from(shares)?);
        }
        if has(PADDING) {
            plan = plan.with_padding(ClientHelloPaddingPlan::boringssl(0)?);
        }
        Ok(Some(plan))
    }
}

#[derive(Debug)]
struct ShadowTlsV3Retry;

impl CapturesServerHello for ShadowTlsV3Retry {
    fn capture_server_hello(&self, _: &[u8], is_retry: bool) -> Result<(), Error> {
        // The pinned uTLS retry rebuilds the hello with the old unsigned session ID,
        // then rejects the echo. Terminate before offering an inconsistent session ID.
        if is_retry {
            return Err(Error::General(
                "tls: server did not echo the legacy session ID".into(),
            ));
        }
        Ok(())
    }
}

/// uTLS feeds SHAKE-256 into Go's math/rand. The two bounded samplers
/// intentionally preserve its distinct Perm and Shuffle draw sequences.
struct SeedStream(Shake256Reader);

impl SeedStream {
    fn new(seed: &[u8; 32]) -> Self {
        let mut shake = Shake256::default();
        shake.update(seed);
        Self(shake.finalize_xof())
    }

    fn int63(&mut self) -> u64 {
        let mut bytes = [0; 8];
        self.0.read(&mut bytes);
        u64::from_be_bytes(bytes) & (i64::MAX as u64)
    }

    fn coin(&mut self, weight: f64) -> bool {
        self.int63() as f64 / i64::MAX as f64 > 1.0 - weight
    }

    fn intn(&mut self, n: u32) -> usize {
        let mut draw = (self.int63() >> 32) as u32;
        if n.is_power_of_two() {
            return (draw & (n - 1)) as usize;
        }
        let limit = i32::MAX as u32 - (1u32 << 31) % n;
        while draw > limit {
            draw = (self.int63() >> 32) as u32;
        }
        (draw % n) as usize
    }

    fn permutation(&mut self, length: usize) -> Vec<usize> {
        let mut result = vec![0; length];
        for index in 0..length {
            let swap = self.intn(index as u32 + 1);
            result[index] = result[swap];
            result[swap] = index;
        }
        result
    }

    fn shuffle<T>(&mut self, values: &mut [T]) {
        for index in (1..values.len()).rev() {
            let n = index as u32 + 1;
            let threshold = n.wrapping_neg() % n;
            let swap = loop {
                let product = (self.int63() >> 31) * u64::from(n);
                if product as u32 >= threshold {
                    break (product >> 32) as usize;
                }
            };
            values.swap(index, swap);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rustls_shaped::ClientConnection;
    use rustls_shaped::client::Resumption;
    use rustls_shaped::crypto::ring;
    use rustls_shaped::pki_types::ServerName;
    use sha2::{Digest, Sha256};

    #[test]
    fn seeded_client_hellos_match_pinned_mihomo_utls() {
        verify_seeded_hellos(
            include_str!("../../../../rust/app-cases/fixtures/tlsmirror-randomized-hellos.txt"),
            false,
        );
    }

    #[test]
    fn seeded_shadow_tls_v3_hellos_match_pinned_mihomo_utls() {
        verify_seeded_hellos(
            include_str!(
                "../../../../rust/app-cases/fixtures/anytls-shadowtls-v3-randomized-hellos.txt"
            ),
            true,
        );
    }

    fn verify_seeded_hellos(vectors: &str, shadow_tls_v3: bool) {
        for vector in vectors.lines() {
            let (seed, expected) = vector.split_once(' ').unwrap();
            let seed: u8 = seed.parse().unwrap();
            let alpn: &[&[u8]] = if shadow_tls_v3 {
                match seed % 4 {
                    0 => &[b"h2", b"http/1.1"],
                    1 => &[b"http/1.1"],
                    2 => &[],
                    _ => &[b"h2"],
                }
            } else if !seed.is_multiple_of(2) {
                &[b"http/1.1"]
            } else {
                &[]
            };
            let mut profile = Randomized::with_seed(&[seed; 32]).unwrap();
            if shadow_tls_v3 {
                profile.configure_shadow_tls_v3(!alpn.is_empty());
            }
            let mut provider = ring::default_provider();
            profile.configure_groups(&mut provider);
            let mut config = rustls_shaped::ClientConfig::builder_with_provider(Arc::new(provider))
                .with_protocol_versions(rustls_shaped::DEFAULT_VERSIONS)
                .unwrap()
                .with_root_certificates(rustls_shaped::RootCertStore::empty())
                .with_no_client_auth();
            config.resumption = Resumption::disabled();
            config.cert_decompressors.clear();
            config.client_hello_customizer = Some(Arc::new(profile));
            config.alpn_protocols = alpn.iter().map(|value| value.to_vec()).collect();
            let mut client =
                ClientConnection::new(Arc::new(config), ServerName::try_from("localhost").unwrap())
                    .unwrap_or_else(|error| panic!("seed {seed}: {error}"));
            let mut wire = Vec::new();
            client.write_tls(&mut wire).unwrap();
            assert_eq!(wire.len(), 5 + read_length(&wire[3..]), "seed {seed}");
            let hello = &mut wire[5..];
            normalize_hello(hello);
            assert_eq!(hex::encode(Sha256::digest(hello)), expected, "seed {seed}");
        }
    }

    fn read_length(bytes: &[u8]) -> usize {
        u16::from_be_bytes(bytes[..2].try_into().unwrap()) as usize
    }

    fn normalize_hello(hello: &mut [u8]) {
        hello[6..38].fill(0);
        let mut offset = 39 + usize::from(hello[38]);
        hello[39..offset].fill(0);
        offset += 2 + read_length(&hello[offset..]);
        offset += 1 + usize::from(hello[offset]);
        let mut extensions = &mut hello[offset + 2..];
        while !extensions.is_empty() {
            let kind = read_length(extensions);
            let end = 4 + read_length(&extensions[2..]);
            if kind == 51 {
                let mut shares = &mut extensions[6..end];
                while !shares.is_empty() {
                    let end = 4 + read_length(&shares[2..]);
                    shares[4..end].fill(0);
                    shares = &mut shares[end..];
                }
            }
            extensions = &mut extensions[end..];
        }
    }
}
