//! Browser ClientHello profiles for the shaped TLS client.

mod randomized;

use std::sync::{Arc, OnceLock};

use hpke::Serializable;
use hpke::kem::{Kem, X25519HkdfSha256};
use rustls_shaped::client::{
    ClientHelloAdvertisedCipherSuites, ClientHelloAdvertisedSupportedGroups,
    ClientHelloAdvertisedSupportedVersions, ClientHelloAlpnProtocols, ClientHelloContext,
    ClientHelloCustomizer, ClientHelloExactExtension, ClientHelloExactExtensions,
    ClientHelloExtensionOrder, ClientHelloExtensionPlan, ClientHelloForcedExtensions,
    ClientHelloGreaseExtension, ClientHelloGreasePlan, ClientHelloKeySharePlan,
    ClientHelloPaddingPlan, ClientHelloPlan, ClientHelloRawExtension, ClientHelloRawExtensions,
    ClientHelloRawKeyShare, ClientHelloRawKeyShares, ClientHelloSessionId, Resumption,
    Tls12Resumption,
};
use rustls_shaped::compress::{
    BROTLI_DECOMPRESSOR, CertDecompressor, DecompressionFailed, ZLIB_DECOMPRESSOR,
};
use rustls_shaped::crypto::{CryptoProvider, SupportedKxGroup};
use rustls_shaped::pki_types::ServerName;
use rustls_shaped::{
    CertificateCompressionAlgorithm, CipherSuite, ClientConfig, ClientConnection, Error,
    NamedGroup, ProtocolVersion,
};
use tokio::io::{AsyncRead, AsyncWrite};

use crate::ca::CaError;
use crate::client::{TlsClientError, TlsClientOptions};
use crate::client_hello::shaped_client_config_with_roots;
pub use crate::shaped_stream::ShapedStream;

const PSK_PRESETS: &[&str] = &["chrome_psk", "chrome_padding_psk_shuffle", "chrome_pq_psk"];

#[must_use]
pub fn supported(name: &str) -> bool {
    name == "randomized" || PSK_PRESETS.contains(&name) || BrowserProfile::named(name).is_some()
}

pub(crate) fn jls_user_agent(name: &str) -> &'static str {
    match BrowserProfile::named(name) {
        Some(BrowserProfile::Safari16 | BrowserProfile::Safari26) => "Safari",
        Some(BrowserProfile::Ios14) => "iOS",
        Some(BrowserProfile::Edge85) => "Edge",
        Some(BrowserProfile::Qq11) => "QQBrowser",
        Some(
            BrowserProfile::Firefox105 | BrowserProfile::Firefox120 | BrowserProfile::Firefox148,
        ) => "Firefox",
        Some(_) => "Chrome",
        None => "Randomized",
    }
}

pub(crate) fn reuses_hybrid_x25519(name: &str) -> bool {
    matches!(
        BrowserProfile::named(name),
        Some(BrowserProfile::Firefox148)
    )
}

/// Connects with the selected browser preset. On failure, returns the carrier
/// so the caller can drain any TLS alert that was queued during the handshake.
pub async fn connect<IO>(
    carrier: IO,
    options: &TlsClientOptions,
    host: &str,
    sequence_nonces: bool,
) -> Result<ShapedStream<IO>, (TlsClientError, IO)>
where
    IO: AsyncRead + AsyncWrite + Unpin,
{
    connect_with_encoding(
        carrier,
        options,
        host,
        sequence_nonces,
        HelloEncoding::Preset,
    )
    .await
}

/// Connects over a WebSocket or HTTPUpgrade carrier with the selected browser
/// preset. Like uTLS `BuildWebsocketHandshakeState`, the preset offers only
/// HTTP/1.1 and gains an ALPN extension when it has none.
pub async fn connect_websocket<IO>(
    carrier: IO,
    options: &TlsClientOptions,
    host: &str,
) -> Result<ShapedStream<IO>, (TlsClientError, IO)>
where
    IO: AsyncRead + AsyncWrite + Unpin,
{
    let mut options = options.clone();
    options.alpn = vec!["http/1.1".to_owned()];
    connect_with_encoding(carrier, &options, host, false, HelloEncoding::Websocket).await
}

/// Connects with the selected browser preset using caller-supplied trust roots.
///
/// When `explicit_alpn` is `true`, the ClientHello advertises `options.alpn`
/// verbatim instead of the preset's fixed ALPN list (omitting ALPS when `h2`
/// is not offered).
pub async fn connect_with_roots<IO>(
    carrier: IO,
    options: &TlsClientOptions,
    host: &str,
    roots: rustls::RootCertStore,
    explicit_alpn: bool,
) -> Result<ShapedStream<IO>, (TlsClientError, IO)>
where
    IO: AsyncRead + AsyncWrite + Unpin,
{
    let encoding = if explicit_alpn {
        HelloEncoding::ExplicitAlpn
    } else {
        HelloEncoding::Preset
    };
    connect_with_encoding_and_roots(carrier, options, host, false, encoding, Some(roots)).await
}

/// Connects to a ShadowTLS v2 handshake peer with the selected browser preset.
pub async fn connect_shadow_tls_v2<IO>(
    carrier: IO,
    options: &TlsClientOptions,
    host: &str,
) -> Result<ShapedStream<IO>, (TlsClientError, IO)>
where
    IO: AsyncRead + AsyncWrite + Unpin,
{
    connect_with_encoding(carrier, options, host, false, HelloEncoding::ShadowTlsV2).await
}

async fn connect_with_encoding<IO>(
    carrier: IO,
    options: &TlsClientOptions,
    host: &str,
    sequence_nonces: bool,
    encoding: HelloEncoding,
) -> Result<ShapedStream<IO>, (TlsClientError, IO)>
where
    IO: AsyncRead + AsyncWrite + Unpin,
{
    connect_with_encoding_and_roots(carrier, options, host, sequence_nonces, encoding, None).await
}

async fn connect_with_encoding_and_roots<IO>(
    carrier: IO,
    options: &TlsClientOptions,
    host: &str,
    sequence_nonces: bool,
    encoding: HelloEncoding,
    roots: Option<rustls::RootCertStore>,
) -> Result<ShapedStream<IO>, (TlsClientError, IO)>
where
    IO: AsyncRead + AsyncWrite + Unpin,
{
    let connection = match connection_with_roots(options, host, sequence_nonces, encoding, roots) {
        Ok(connection) => connection,
        Err(error) => return Err((error, carrier)),
    };
    ShapedStream::connect(carrier, connection)
        .await
        .map_err(|(error, carrier)| (error.into(), carrier))
}

pub(crate) fn connection(
    options: &TlsClientOptions,
    host: &str,
    sequence_nonces: bool,
    encoding: HelloEncoding,
) -> Result<ClientConnection, TlsClientError> {
    connection_with_roots(options, host, sequence_nonces, encoding, None)
}

fn connection_with_roots(
    options: &TlsClientOptions,
    host: &str,
    sequence_nonces: bool,
    encoding: HelloEncoding,
    roots: Option<rustls::RootCertStore>,
) -> Result<ClientConnection, TlsClientError> {
    let config = client_config_with_roots(options, sequence_nonces, encoding, roots)?;
    let name = options
        .server_name
        .as_deref()
        .filter(|name| !name.is_empty())
        .unwrap_or(host);
    let name = ServerName::try_from(name.to_owned())
        .map_err(|_| TlsClientError::InvalidServerName(name.to_owned()))?;
    ClientConnection::new(Arc::new(config), name)
        .map_err(|error| CaError::Tls(error.to_string()).into())
}

pub(crate) fn client_config(
    options: &TlsClientOptions,
    sequence_nonces: bool,
    encoding: HelloEncoding,
) -> Result<ClientConfig, TlsClientError> {
    client_config_with_roots(options, sequence_nonces, encoding, None)
}

fn client_config_with_roots(
    options: &TlsClientOptions,
    sequence_nonces: bool,
    encoding: HelloEncoding,
    roots: Option<rustls::RootCertStore>,
) -> Result<ClientConfig, TlsClientError> {
    let provider = if sequence_nonces {
        crate::tls12_sequence::shaped_provider()
    } else {
        Arc::new(rustls_shaped::crypto::ring::default_provider())
    };
    configure_client(options, provider, sequence_nonces, encoding, roots)
}

/// Builds the browser profile selected by the pinned Restls client.
pub fn restls_client_config(
    options: &TlsClientOptions,
    provider: CryptoProvider,
    tls12_hint: bool,
    force_tls12: bool,
) -> Result<ClientConfig, TlsClientError> {
    let mut config = configure_client(
        options,
        Arc::new(provider),
        false,
        HelloEncoding::Restls { force_tls12 },
        None,
    )?;
    let name = options.client_fingerprint.as_deref().unwrap_or_default();
    if tls12_hint
        && matches!(
            BrowserProfile::restls(name),
            BrowserProfile::Chrome106 | BrowserProfile::Firefox105
        )
    {
        // Only these two Restls presets include a session-ticket extension.
        config.resumption =
            Resumption::in_memory_sessions(1).tls12_resumption(Tls12Resumption::TicketsOnly);
    }
    Ok(config)
}

fn configure_client(
    options: &TlsClientOptions,
    mut provider: Arc<CryptoProvider>,
    sequence_nonces: bool,
    encoding: HelloEncoding,
    roots: Option<rustls::RootCertStore>,
) -> Result<ClientConfig, TlsClientError> {
    let name = options.client_fingerprint.as_deref().unwrap_or_default();
    // Mihomo sets neither ClientSessionCache nor OmitEmptyPsk for TLSMirror.
    // uTLS rejects these presets before writing an empty PSK extension.
    let restls = matches!(encoding, HelloEncoding::Restls { .. });
    if !restls && PSK_PRESETS.contains(&name) {
        return Err(CaError::Tls("empty psk detected".to_owned()).into());
    }
    let real_ech = options.ech.is_some();
    let provider_config = Arc::make_mut(&mut provider);
    provider_config
        .cipher_suites
        .extend_from_slice(crate::tls12_cbc::SUITES);
    provider_config
        .cipher_suites
        .extend_from_slice(crate::tls12_cbc::RSA_SUITES);
    provider_config
        .cipher_suites
        .extend_from_slice(crate::tls12_rc4::SUITES);
    provider_config
        .cipher_suites
        .extend_from_slice(crate::tls12_rsa::gcm_suites(sequence_nonces));
    crate::ecdsa_sha512::configure(provider_config);
    let unsupported_ech = || {
        CaError::Tls(format!(
            "ECH with the {name} client fingerprint is unavailable"
        ))
    };
    let customizer: Arc<dyn ClientHelloCustomizer>;
    let (tls13, legacy_tls, cert_decompressors) = if name == "randomized" && !restls {
        if real_ech {
            return Err(unsupported_ech().into());
        }
        let mut randomized =
            randomized::Randomized::process().map_err(|error| CaError::Tls(error.to_string()))?;
        if encoding == HelloEncoding::ShadowTlsV2 {
            Arc::make_mut(&mut randomized).configure_shadow_tls_v2(options.alpn == ["http/1.1"]);
        }
        if encoding == HelloEncoding::Standard {
            Arc::make_mut(&mut randomized).configure_shadow_tls_v3(options.alpn == ["http/1.1"]);
        }
        if encoding == HelloEncoding::Websocket {
            Arc::make_mut(&mut randomized).configure_websocket();
        }
        if matches!(
            encoding,
            HelloEncoding::Jls {
                explicit_alpn: true
            } | HelloEncoding::ExplicitAlpn
        ) {
            Arc::make_mut(&mut randomized).configure_jls_alpn(&options.alpn);
        }
        if let HelloEncoding::Reality {
            support_x25519mlkem768: false,
        } = encoding
        {
            Arc::make_mut(&mut randomized).remove_x25519mlkem768();
        }
        randomized.configure_groups(provider_config);
        let tls13 = randomized.tls13();
        let legacy_tls = randomized.legacy_tls();
        customizer = randomized;
        (tls13, legacy_tls, &[][..])
    } else {
        let profile = if restls {
            Some(BrowserProfile::restls(name))
        } else {
            BrowserProfile::named(name)
        }
        .ok_or_else(|| CaError::Tls(format!("TLS client fingerprint {name:?} is unavailable")))?;
        let wire = profile.wire();
        if real_ech && !wire.extension_order.contains(&ECH) {
            return Err(unsupported_ech().into());
        }
        if let Some(hybrid) = wire
            .hybrid_key_exchange
            .filter(|group| encoding.allows_group(group.name()))
        {
            provider_config.kx_groups.push(hybrid);
        }
        if wire.groups.contains(&u16::from(NamedGroup::secp521r1)) {
            provider_config.kx_groups.push(crate::p521_kx::GROUP);
        }
        customizer = Arc::new(Fingerprint {
            profile,
            real_ech,
            encoding,
        });
        (
            !wire.versions.is_empty(),
            crate::legacy_tls::config(
                !real_ech && (wire.versions.is_empty() || wire.versions.contains(&0x0301)),
                !real_ech && (wire.versions.is_empty() || wire.versions.contains(&0x0302)),
            ),
            wire.cert_decompressors,
        )
    };
    let versions = if tls13 {
        rustls_shaped::DEFAULT_VERSIONS
    } else {
        &[&rustls_shaped::version::TLS12]
    };
    let mut config = shaped_client_config_with_roots(
        options,
        provider,
        versions,
        options.ech.as_ref(),
        legacy_tls,
        roots,
    )?;
    if encoding != HelloEncoding::Standard {
        config.cert_decompressors = cert_decompressors.to_vec();
    }
    config.resumption = Resumption::disabled();
    config.tls12_rsa_encryptor = Some(crate::tls12_rsa::ENCRYPTOR);
    config.server_cert_failure_alert = Some(rustls_shaped::AlertDescription::BadCertificate);
    config.client_hello_customizer = Some(customizer);
    Ok(config)
}

const ALPS: u16 = 0x4469;
const ALPS_NEW: u16 = 0x44cd;
const CERTIFICATE_COMPRESSION: u16 = 27;
const CHANNEL_ID: u16 = 30031;
const DELEGATED_CREDENTIALS: u16 = 34;
const ECH: u16 = 0xfe0d;
const EXTENDED_MASTER_SECRET: u16 = 23;
const NEXT_PROTOCOL_NEGOTIATION: u16 = 13172;
const PADDING: u16 = 21;
const PSK_KEY_EXCHANGE_MODES: u16 = 45;
const RECORD_SIZE_LIMIT: u16 = 28;
const SUPPORTED_VERSIONS: u16 = 43;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum HelloEncoding {
    Preset,
    /// The preset using the caller's explicit `options.alpn` list.
    ExplicitAlpn,
    /// The preset with an HTTP/1.1-only ALPN extension for WebSocket carriers.
    Websocket,
    ShadowTlsV2,
    Standard,
    Restls {
        force_tls12: bool,
    },
    Jls {
        explicit_alpn: bool,
    },
    Reality {
        support_x25519mlkem768: bool,
    },
}

impl HelloEncoding {
    fn allows_group(self, group: NamedGroup) -> bool {
        // uTLS strips X25519MLKEM768 for ShadowTLS v2 and for REALITY when disabled.
        match self {
            Self::ShadowTlsV2
            | Self::Reality {
                support_x25519mlkem768: false,
            } => group != NamedGroup::X25519MLKEM768,
            _ => true,
        }
    }
}

// uTLS clears the preset encoding before setting the authenticated session ID.
// Its standard serializer keeps the resolved extension state in this order.
const STANDARD_EXTENSION_ORDER: &[u16] =
    &[0, 11, 35, 65281, 23, 18, 5, 10, 13, 50, 16, 43, 44, 51, 45];
const RESTLS_TICKET_EXTENSION_ORDER: &[u16] =
    &[0, 5, 10, 11, 35, 13, 65281, 23, 16, 18, 43, 51, 45];
const CERT_SIGNATURES: &[u16] = &[
    0x0804, 0x0403, 0x0807, 0x0805, 0x0806, 0x0401, 0x0501, 0x0601, 0x0503, 0x0603, 0x0201, 0x0203,
];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum BrowserProfile {
    Safari16,
    Safari26,
    Ios14,
    Chrome106,
    Chrome115Pq,
    Chrome120,
    Chrome133,
    Edge85,
    Qq11,
    Qihoo36075,
    Firefox105,
    Firefox120,
    Firefox148,
    Android11,
}

impl BrowserProfile {
    fn restls(name: &str) -> Self {
        match name {
            "firefox" => Self::Firefox105,
            "safari" => Self::Safari16,
            "ios" => Self::Ios14,
            _ => Self::Chrome106,
        }
    }
    fn named(name: &str) -> Option<Self> {
        match name {
            "safari16" => Some(Self::Safari16),
            "safari" => Some(Self::Safari26),
            "ios" => Some(Self::Ios14),
            "chrome_psk_shuffle" => Some(Self::Chrome106),
            "chrome_pq" => Some(Self::Chrome115Pq),
            "chrome120" => Some(Self::Chrome120),
            "chrome" => Some(Self::Chrome133),
            "edge" => Some(Self::Edge85),
            "qq" => Some(Self::Qq11),
            "360" => Some(Self::Qihoo36075),
            "firefox120" => Some(Self::Firefox120),
            "firefox" => Some(Self::Firefox148),
            "android" => Some(Self::Android11),
            "random" => Some(Self::random()),
            _ => None,
        }
    }

    fn random() -> Self {
        static PROFILE: OnceLock<BrowserProfile> = OnceLock::new();
        // Mihomo keeps this choice for the life of the process.
        *PROFILE.get_or_init(|| match rand::random_range(0..12) {
            0..=5 => Self::Chrome133,
            6..=8 => Self::Safari26,
            9..=10 => Self::Ios14,
            _ => Self::Firefox148,
        })
    }

    fn wire(self) -> &'static WireProfile {
        match self {
            Self::Safari16 => &SAFARI16,
            Self::Safari26 => &SAFARI26,
            Self::Ios14 => &IOS14,
            Self::Chrome106 => &CHROME106,
            Self::Chrome115Pq => &CHROME115_PQ,
            Self::Chrome120 => &CHROME120,
            Self::Chrome133 => &CHROME133,
            Self::Edge85 => &EDGE85,
            Self::Qq11 => &QQ11,
            Self::Qihoo36075 => &QIHOO36075,
            Self::Firefox105 => &FIREFOX105,
            Self::Firefox120 => &FIREFOX120,
            Self::Firefox148 => &FIREFOX148,
            Self::Android11 => &ANDROID11,
        }
    }
}

struct WireProfile {
    cipher_suites: &'static [u16],
    signatures: &'static [u16],
    groups: &'static [u16],
    versions: &'static [u16],
    extension_order: &'static [u16],
    cert_decompressors: &'static [&'static dyn CertDecompressor],
    hybrid_key_exchange: Option<&'static dyn SupportedKxGroup>,
}

// Wire fields from the browser presets in Mihomo's pinned uTLS.
const SAFARI16: WireProfile = WireProfile {
    cipher_suites: &[
        0x1301, 0x1302, 0x1303, 0xc02c, 0xc02b, 0xcca9, 0xc030, 0xc02f, 0xcca8, 0xc00a, 0xc009,
        0xc014, 0xc013, 0x009d, 0x009c, 0x0035, 0x002f, 0xc008, 0xc012, 0x000a,
    ],
    signatures: &[
        0x0403, 0x0804, 0x0401, 0x0503, 0x0203, 0x0805, 0x0805, 0x0501, 0x0806, 0x0601, 0x0201,
    ],
    groups: &[29, 23, 24, 25],
    versions: &[0x0304, 0x0303, 0x0302, 0x0301],
    extension_order: &[0, 23, 65281, 10, 11, 16, 5, 13, 18, 51, 45, 43, 27],
    cert_decompressors: &[ZLIB_DECOMPRESSOR],
    hybrid_key_exchange: None,
};

const SAFARI26: WireProfile = WireProfile {
    cipher_suites: &[
        0x1302, 0x1303, 0x1301, 0xc02c, 0xc02b, 0xcca9, 0xc030, 0xc02f, 0xcca8, 0xc00a, 0xc009,
        0xc014, 0xc013, 0x009d, 0x009c, 0x0035, 0x002f, 0xc008, 0xc012, 0x000a,
    ],
    signatures: &[
        0x0403, 0x0804, 0x0401, 0x0503, 0x0805, 0x0805, 0x0501, 0x0806, 0x0601, 0x0201,
    ],
    groups: &[0x11ec, 29, 23, 24, 25],
    versions: &[0x0304, 0x0303],
    hybrid_key_exchange: Some(crate::kem::X25519_MLKEM768),
    ..SAFARI16
};

const IOS14: WireProfile = WireProfile {
    cipher_suites: &[
        0x1301, 0x1302, 0x1303, 0xc02c, 0xc02b, 0xcca9, 0xc030, 0xc02f, 0xcca8, 0xc024, 0xc023,
        0xc00a, 0xc009, 0xc028, 0xc027, 0xc014, 0xc013, 0x009d, 0x009c, 0x003d, 0x003c, 0x0035,
        0x002f, 0xc008, 0xc012, 0x000a,
    ],
    extension_order: &[0, 23, 65281, 10, 11, 16, 5, 13, 18, 51, 45, 43],
    cert_decompressors: &[],
    ..SAFARI16
};

const CHROME106: WireProfile = WireProfile {
    cipher_suites: &[
        0x1301, 0x1302, 0x1303, 0xc02b, 0xc02f, 0xc02c, 0xc030, 0xcca9, 0xcca8, 0xc013, 0xc014,
        0x009c, 0x009d, 0x002f, 0x0035,
    ],
    signatures: &[
        0x0403, 0x0804, 0x0401, 0x0503, 0x0805, 0x0501, 0x0806, 0x0601,
    ],
    groups: &[29, 23, 24],
    versions: &[0x0304, 0x0303],
    extension_order: &[
        0, 23, 65281, 10, 11, 35, 16, 5, 13, 18, 51, 45, 43, 27, ALPS,
    ],
    cert_decompressors: &[BROTLI_DECOMPRESSOR],
    hybrid_key_exchange: None,
};

const CHROME120: WireProfile = WireProfile {
    extension_order: &[
        0, 23, 65281, 10, 11, 35, 16, 5, 13, 18, 51, 45, 43, 27, ALPS, ECH,
    ],
    ..CHROME106
};

const CHROME115_PQ: WireProfile = WireProfile {
    groups: &[crate::kem::KYBER_DRAFT00_GROUP_ID, 29, 23, 24],
    hybrid_key_exchange: Some(crate::kem::X25519_KYBER768_DRAFT00),
    ..CHROME106
};

const CHROME133: WireProfile = WireProfile {
    groups: &[0x11ec, 29, 23, 24],
    extension_order: &[
        0, 23, 65281, 10, 11, 35, 16, 5, 13, 18, 51, 45, 43, 27, ALPS_NEW, ECH,
    ],
    hybrid_key_exchange: Some(crate::kem::X25519_MLKEM768),
    ..CHROME120
};

const EDGE85: WireProfile = WireProfile {
    versions: &[0x0304, 0x0303, 0x0302, 0x0301],
    extension_order: &[0, 23, 65281, 10, 11, 35, 16, 5, 13, 18, 51, 45, 43, 27],
    ..CHROME120
};

const QQ11: WireProfile = WireProfile {
    extension_order: &[
        0, 23, 65281, 10, 11, 35, 16, 5, 13, 18, 51, 45, 43, 27, ALPS,
    ],
    ..EDGE85
};

const QIHOO36075: WireProfile = WireProfile {
    cipher_suites: &[
        0xc00a, 0xc014, 0x0039, 0x006b, 0x0035, 0x003d, 0xc007, 0xc009, 0xc023, 0xc011, 0xc013,
        0xc027, 0x0033, 0x0067, 0x0032, 0x0005, 0x0004, 0x002f, 0x003c, 0x000a,
    ],
    signatures: &[
        0x0401, 0x0501, 0x0201, 0x0403, 0x0503, 0x0203, 0x0402, 0x0202,
    ],
    groups: &[23, 24, 25],
    versions: &[],
    extension_order: &[
        0,
        65281,
        10,
        11,
        35,
        NEXT_PROTOCOL_NEGOTIATION,
        16,
        CHANNEL_ID,
        5,
        13,
    ],
    cert_decompressors: &[],
    hybrid_key_exchange: None,
};

const FIREFOX105: WireProfile = WireProfile {
    extension_order: &[
        0,
        23,
        65281,
        10,
        11,
        35,
        16,
        5,
        DELEGATED_CREDENTIALS,
        51,
        43,
        13,
        45,
        RECORD_SIZE_LIMIT,
        PADDING,
    ],
    ..FIREFOX120
};

const FIREFOX120: WireProfile = WireProfile {
    cipher_suites: &[
        0x1301, 0x1303, 0x1302, 0xc02b, 0xc02f, 0xcca9, 0xcca8, 0xc02c, 0xc030, 0xc00a, 0xc009,
        0xc013, 0xc014, 0x009c, 0x009d, 0x002f, 0x0035,
    ],
    signatures: &[
        0x0403, 0x0503, 0x0603, 0x0804, 0x0805, 0x0806, 0x0401, 0x0501, 0x0601, 0x0203, 0x0201,
    ],
    groups: &[29, 23, 24, 25, 256, 257],
    versions: &[0x0304, 0x0303],
    extension_order: &[
        0,
        23,
        65281,
        10,
        11,
        35,
        16,
        5,
        DELEGATED_CREDENTIALS,
        51,
        43,
        13,
        45,
        RECORD_SIZE_LIMIT,
        ECH,
    ],
    cert_decompressors: &[],
    hybrid_key_exchange: None,
};

const FIREFOX148: WireProfile = WireProfile {
    groups: &[0x11ec, 29, 23, 24, 25, 256, 257],
    extension_order: &[
        0,
        23,
        65281,
        10,
        11,
        16,
        5,
        DELEGATED_CREDENTIALS,
        18,
        51,
        43,
        13,
        RECORD_SIZE_LIMIT,
        27,
        ECH,
    ],
    cert_decompressors: &[ZLIB_DECOMPRESSOR, BROTLI_DECOMPRESSOR, &ZstdDecompressor],
    hybrid_key_exchange: Some(crate::kem::X25519_MLKEM768_REUSE_X25519),
    ..FIREFOX120
};

const ANDROID11: WireProfile = WireProfile {
    cipher_suites: &[
        0xc02b, 0xc02c, 0xcca9, 0xc02f, 0xc030, 0xcca8, 0xc013, 0xc014, 0x009c, 0x009d, 0x002f,
        0x0035,
    ],
    signatures: &[
        0x0403, 0x0804, 0x0401, 0x0503, 0x0805, 0x0501, 0x0806, 0x0601, 0x0201,
    ],
    groups: &[29, 23, 24],
    versions: &[],
    extension_order: &[0, 23, 65281, 10, 11, 5, 13],
    cert_decompressors: &[],
    hybrid_key_exchange: None,
};

#[derive(Debug)]
struct Fingerprint {
    profile: BrowserProfile,
    real_ech: bool,
    encoding: HelloEncoding,
}

impl ClientHelloCustomizer for Fingerprint {
    fn build_client_hello_plan(
        &self,
        context: ClientHelloContext<'_>,
    ) -> Result<Option<ClientHelloPlan>, Error> {
        let wire = self.profile.wire();
        let explicit_alpn = matches!(
            self.encoding,
            HelloEncoding::Jls {
                explicit_alpn: true
            } | HelloEncoding::ExplicitAlpn
        );
        let explicit_without_h2 =
            explicit_alpn && !context.alpn_protocols.iter().any(|alpn| alpn == b"h2");
        let restls_ticket =
            matches!(self.encoding, HelloEncoding::Restls { .. }) && context.offers_tls12_ticket;
        let standard = self.encoding == HelloEncoding::Standard || restls_ticket;
        let http1_only = matches!(
            self.encoding,
            HelloEncoding::ShadowTlsV2 | HelloEncoding::Standard | HelloEncoding::Websocket
        ) && context.alpn_protocols == [b"http/1.1"];
        let mut order = wire.extension_order.to_vec();
        if explicit_without_h2 {
            order.retain(|kind| ![ALPS, ALPS_NEW].contains(kind));
        }
        if explicit_alpn && context.alpn_protocols.is_empty() {
            order.retain(|kind| *kind != 16);
        } else if explicit_alpn && !order.contains(&16) {
            order.push(16);
        }
        let mut forced = ClientHelloForcedExtensions::new().with_renegotiation_info_empty();
        let mut exact = vec![ClientHelloExactExtension::new(
            13,
            signature_list(wire.signatures),
        )?];
        let mut plan = ClientHelloPlan::new();
        let mut groups = wire.groups.to_vec();
        groups.retain(|&group| self.encoding.allows_group(NamedGroup::from(group)));
        let mut versions = wire.versions.to_vec();
        if matches!(self.encoding, HelloEncoding::Restls { force_tls12: true }) {
            // The pinned preset keeps its key shares and caps the advertised versions.
            versions.retain(|version| *version <= u16::from(ProtocolVersion::TLSv1_2));
        }
        match self.profile {
            BrowserProfile::Safari16 | BrowserProfile::Safari26 | BrowserProfile::Ios14 => {
                forced = forced.with_signed_certificate_timestamp_empty();
            }
            BrowserProfile::Edge85 | BrowserProfile::Qq11 => {
                forced = forced
                    .with_session_ticket_request()
                    .with_signed_certificate_timestamp_empty();
            }
            BrowserProfile::Chrome106
            | BrowserProfile::Chrome115Pq
            | BrowserProfile::Chrome120
            | BrowserProfile::Chrome133 => {
                forced = forced.with_signed_certificate_timestamp_empty();
                if !restls_ticket {
                    forced = forced.with_session_ticket_request();
                }
                if self.real_ech {
                    plan = plan.with_utls_ech_retry_key_shares();
                } else if !standard && wire.extension_order.contains(&ECH) {
                    exact.push(ClientHelloExactExtension::new(
                        ECH,
                        grease_ech(1, 144 + 32 * rand::random_range(0..4))?,
                    )?);
                }
                if !standard {
                    // uTLS includes the first, fixed GREASE slot when choosing
                    // a shuffle index and skips the swap if that slot is chosen.
                    for index in (1..=order.len()).rev() {
                        let other = rand::random_range(0..=index);
                        if other != 0 {
                            order.swap(index - 1, other - 1);
                        }
                    }
                }
            }
            BrowserProfile::Firefox105
            | BrowserProfile::Firefox120
            | BrowserProfile::Firefox148 => {
                if matches!(self.profile, BrowserProfile::Firefox148) {
                    forced = forced.with_signed_certificate_timestamp_empty();
                    plan = plan.with_extensions(ClientHelloExtensionPlan::try_from(vec![
                        PSK_KEY_EXCHANGE_MODES,
                    ])?);
                    if self.real_ech {
                        plan = plan.with_utls_ech_retry_key_shares();
                    }
                } else if !restls_ticket {
                    forced = forced.with_session_ticket_request();
                }
                if !self.real_ech && !standard && wire.extension_order.contains(&ECH) {
                    exact.push(ClientHelloExactExtension::new(
                        ECH,
                        grease_ech(1 + 2 * rand::random_range(0..2), 239)?,
                    )?);
                }
                if !standard {
                    plan = plan.with_raw_extensions(ClientHelloRawExtensions::try_from(vec![
                        ClientHelloRawExtension::new(
                            DELEGATED_CREDENTIALS,
                            signature_list(&[0x0403, 0x0503, 0x0603, 0x0203]),
                        )?,
                        ClientHelloRawExtension::new(
                            RECORD_SIZE_LIMIT,
                            0x4001u16.to_be_bytes().to_vec(),
                        )?,
                    ])?);
                }
                if self.profile == BrowserProfile::Firefox105 && !restls_ticket {
                    plan = plan.with_padding(ClientHelloPaddingPlan::boringssl(0)?);
                }
                // The pinned uTLS keeps only the first classical private key
                // from the preset. A server selecting the initial P-256 share
                // therefore gets illegal_parameter, just as in the Go client.
                plan = plan.with_raw_key_shares(raw_p256_share(context)?);
            }
            BrowserProfile::Android11 | BrowserProfile::Qihoo36075 => {
                // These TLS 1.2 presets send a fresh 32-byte legacy session ID.
                let mut session_id = vec![0; 32];
                getrandom::fill(&mut session_id)
                    .map_err(|error| Error::General(error.to_string()))?;
                plan = plan.with_session_id(ClientHelloSessionId::try_from(session_id)?);
                if matches!(self.profile, BrowserProfile::Qihoo36075) {
                    forced = forced.with_session_ticket_request();
                    if !standard {
                        for extension in [NEXT_PROTOCOL_NEGOTIATION, CHANNEL_ID] {
                            exact.push(ClientHelloExactExtension::new(extension, Vec::new())?);
                        }
                        plan = plan.with_extensions(ClientHelloExtensionPlan::try_from(vec![
                            EXTENDED_MASTER_SECRET,
                            SUPPORTED_VERSIONS,
                        ])?);
                    }
                    plan = plan.with_alpn_protocols(ClientHelloAlpnProtocols::try_from(vec![
                        b"spdy/2".to_vec(),
                        b"spdy/3".to_vec(),
                        b"spdy/3.1".to_vec(),
                        b"http/1.1".to_vec(),
                    ])?);
                } else if !standard {
                    plan = plan
                        .with_extensions(ClientHelloExtensionPlan::try_from(vec![
                            SUPPORTED_VERSIONS,
                        ])?)
                        .with_alpn_protocols(ClientHelloAlpnProtocols::try_from(Vec::new())?);
                }
            }
        }

        if restls_ticket {
            // Restls re-encodes the populated hello when adding a ticket.
            order = RESTLS_TICKET_EXTENSION_ORDER.to_vec();
            forced = forced.with_signed_certificate_timestamp_empty();
            plan = plan.with_extensions(ClientHelloExtensionPlan::try_from(vec![
                CERTIFICATE_COMPRESSION,
            ])?);
        } else if standard {
            order = STANDARD_EXTENSION_ORDER.to_vec();
            forced = forced.with_signed_certificate_timestamp_empty();
            exact.push(ClientHelloExactExtension::new(
                50,
                signature_list(CERT_SIGNATURES),
            )?);
            if versions.is_empty() {
                plan = plan.with_advertised_supported_versions(
                    ClientHelloAdvertisedSupportedVersions::try_from(vec![
                        ProtocolVersion::TLSv1_2,
                        ProtocolVersion::TLSv1_1,
                        ProtocolVersion::TLSv1_0,
                    ])?,
                );
            }
        } else if let Some(alps) = [ALPS, ALPS_NEW]
            .into_iter()
            .find(|extension| order.contains(extension))
        {
            exact.push(ClientHelloExactExtension::new(
                alps,
                b"\x00\x03\x02h2".to_vec(),
            )?);
        }

        if matches!(
            self.profile,
            BrowserProfile::Safari16
                | BrowserProfile::Safari26
                | BrowserProfile::Ios14
                | BrowserProfile::Chrome106
                | BrowserProfile::Chrome115Pq
                | BrowserProfile::Chrome120
                | BrowserProfile::Chrome133
                | BrowserProfile::Edge85
                | BrowserProfile::Qq11
        ) {
            let mut random = [0; 5];
            getrandom::fill(&mut random).map_err(|error| Error::General(error.to_string()))?;
            let [suite, first, group, version, mut last] = random.map(grease);
            if last == first {
                last = grease(random[4].wrapping_add(1));
            }
            let mut grease = ClientHelloGreasePlan::new(suite)?.with_cipher_suite_position(0);
            if !standard {
                grease = grease
                    .with_extension(ClientHelloGreaseExtension::new(first, 0, Vec::new())?)?
                    .with_extension(ClientHelloGreaseExtension::new(last, order.len(), vec![0])?)?;
            }
            if !standard
                && matches!(
                    self.profile,
                    BrowserProfile::Safari16
                        | BrowserProfile::Ios14
                        | BrowserProfile::Chrome106
                        | BrowserProfile::Chrome115Pq
                        | BrowserProfile::Chrome120
                        | BrowserProfile::Edge85
                        | BrowserProfile::Qq11
                )
            {
                order.push(PADDING);
                plan = plan.with_padding(ClientHelloPaddingPlan::boringssl(0)?);
            }
            groups.insert(0, group);
            versions.insert(0, version);
            let shares = ClientHelloRawKeyShares::try_from(vec![ClientHelloRawKeyShare::new_at(
                0,
                NamedGroup::from(group),
                vec![0],
            )?])?;
            plan = plan.with_raw_key_shares(shares).with_grease(grease);
        }
        if http1_only && !order.contains(&16) {
            order.push(16);
        }
        let cipher_suites = wire
            .cipher_suites
            .iter()
            .copied()
            .map(CipherSuite::from)
            .collect::<Vec<_>>();
        let groups = groups.into_iter().map(NamedGroup::from).collect::<Vec<_>>();
        if !versions.is_empty() {
            let versions = versions
                .into_iter()
                .map(ProtocolVersion::from)
                .collect::<Vec<_>>();
            let shares = if let Some(hybrid) = wire
                .hybrid_key_exchange
                .filter(|group| self.encoding.allows_group(group.name()))
            {
                vec![hybrid.name(), NamedGroup::X25519]
            } else {
                vec![NamedGroup::X25519]
            };
            plan = plan
                .with_advertised_supported_versions(
                    ClientHelloAdvertisedSupportedVersions::try_from(versions)?,
                )
                .with_key_share_plan(ClientHelloKeySharePlan::try_from(shares)?)
                .with_alpn_protocols(ClientHelloAlpnProtocols::try_from(vec![
                    b"h2".to_vec(),
                    b"http/1.1".to_vec(),
                ])?);
        }
        if http1_only {
            plan = plan.with_alpn_protocols(ClientHelloAlpnProtocols::try_from(vec![
                b"http/1.1".to_vec(),
            ])?);
        }
        if explicit_alpn {
            plan = plan.with_alpn_protocols(ClientHelloAlpnProtocols::try_from(
                context.alpn_protocols.to_vec(),
            )?);
        }
        Ok(Some(
            plan.with_advertised_cipher_suites(ClientHelloAdvertisedCipherSuites::try_from(
                cipher_suites,
            )?)
            .with_exact_extensions(ClientHelloExactExtensions::try_from(exact)?)
            .with_extension_order(ClientHelloExtensionOrder::try_from(order)?)
            .with_forced_extensions(forced)
            .with_advertised_supported_groups(
                ClientHelloAdvertisedSupportedGroups::try_from(groups)?,
            ),
        ))
    }
}

fn raw_p256_share(context: ClientHelloContext<'_>) -> Result<ClientHelloRawKeyShares, Error> {
    let p256 = context
        .crypto_provider
        .kx_groups
        .iter()
        .find(|group| group.name() == NamedGroup::secp256r1)
        .ok_or_else(|| {
            Error::General("TLS fingerprint requires a P-256 public key share".into())
        })?;
    ClientHelloRawKeyShares::try_from(vec![ClientHelloRawKeyShare::new(
        NamedGroup::secp256r1,
        p256.start()?.pub_key().to_vec(),
    )?])
}

fn signature_list(signatures: &[u16]) -> Vec<u8> {
    // Keep the wire list, including legacy SHA-1, separate from the verifier.
    let mut body = ((signatures.len() * 2) as u16).to_be_bytes().to_vec();
    body.extend(signatures.iter().copied().flat_map(u16::to_be_bytes));
    body
}

fn grease_ech(aead: u16, payload_size: u16) -> Result<Vec<u8>, Error> {
    // GREASE ECH carries a fresh X25519 public key and an opaque dummy payload.
    let (_, key) = X25519HkdfSha256::gen_keypair();
    let key = key.to_bytes();
    let mut random = vec![0; 1 + usize::from(payload_size)];
    getrandom::fill(&mut random).map_err(|error| Error::General(error.to_string()))?;
    let mut body = Vec::with_capacity(10 + key.len() + usize::from(payload_size));
    // Outer ClientHello, HKDF-SHA256, AEAD ID, random config ID.
    body.extend([0, 0, 1]);
    body.extend(aead.to_be_bytes());
    body.push(random[0]);
    body.extend((key.len() as u16).to_be_bytes());
    body.extend_from_slice(&key);
    body.extend(payload_size.to_be_bytes());
    body.extend_from_slice(&random[1..]);
    Ok(body)
}

fn grease(byte: u8) -> u16 {
    u16::from_be_bytes([(byte << 4) | 0x0a; 2])
}

#[derive(Debug)]
struct ZstdDecompressor;

impl CertDecompressor for ZstdDecompressor {
    fn decompress(&self, input: &[u8], output: &mut [u8]) -> Result<(), DecompressionFailed> {
        use std::io::Read;

        // Bound the frame window independently of the TLS certificate length.
        const MAX_WINDOW: u64 = 8 * 1024 * 1024;
        let mut decoder = mahoro_zstd::Decoder::with_window_limit(input, MAX_WINDOW);
        decoder
            .read_exact(output)
            .map_err(|_| DecompressionFailed)?;
        if decoder.read(&mut [0]).map_err(|_| DecompressionFailed)? != 0 {
            return Err(DecompressionFailed);
        }
        Ok(())
    }

    fn algorithm(&self) -> CertificateCompressionAlgorithm {
        CertificateCompressionAlgorithm::Zstd
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::client::EchSource;
    use crate::client_hello::shaped_client_config_with_ech;
    use rustls_shaped::compress::{CertCompressor, CompressionFailed, CompressionLevel};
    use rustls_shaped::crypto::ring::kx_group::{SECP256R1, X25519};
    use rustls_shaped::pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer};
    use std::io::{Read, Write};
    use std::sync::atomic::{AtomicBool, Ordering};
    use tokio::io::{AsyncReadExt, AsyncWriteExt, duplex};
    use tokio_rustls::TlsAcceptor;

    #[derive(Debug)]
    struct Brotli;

    static BROTLI_USED: AtomicBool = AtomicBool::new(false);
    static ZSTD_USED: AtomicBool = AtomicBool::new(false);

    #[derive(Debug)]
    struct Zstd;

    #[test]
    fn random_fingerprint_remains_fixed_for_the_process() {
        let expected = BrowserProfile::named("random").unwrap();
        assert!(matches!(
            expected,
            BrowserProfile::Chrome133
                | BrowserProfile::Safari26
                | BrowserProfile::Ios14
                | BrowserProfile::Firefox148
        ));
        for _ in 0..64 {
            assert_eq!(BrowserProfile::named("random"), Some(expected));
        }
    }

    #[test]
    fn version_extension_cannot_be_omitted_in_a_tls13_offer() {
        let mut config = shaped_client_config_with_ech(
            &TlsClientOptions::default(),
            Arc::new(rustls_shaped::crypto::ring::default_provider()),
            &[&rustls_shaped::version::TLS13],
            None,
            None,
        )
        .unwrap();
        config.client_hello_customizer = Some(Arc::new(Fingerprint {
            profile: BrowserProfile::Android11,
            real_ech: false,
            encoding: HelloEncoding::Preset,
        }));
        let connection =
            ClientConnection::new(Arc::new(config), ServerName::try_from("localhost").unwrap());
        assert!(
            matches!(connection, Err(Error::General(message)) if message.contains("cannot disable a required extension"))
        );
    }

    impl CertCompressor for Brotli {
        fn compress(
            &self,
            input: Vec<u8>,
            level: CompressionLevel,
        ) -> Result<Vec<u8>, CompressionFailed> {
            let compressor = rustls_shaped::compress::default_cert_compressors()
                .iter()
                .find(|compressor| compressor.algorithm() == self.algorithm())
                .unwrap();
            let compressed = compressor.compress(input, level)?;
            BROTLI_USED.store(true, Ordering::Relaxed);
            Ok(compressed)
        }

        fn algorithm(&self) -> CertificateCompressionAlgorithm {
            CertificateCompressionAlgorithm::Brotli
        }
    }

    impl CertCompressor for Zstd {
        fn compress(
            &self,
            input: Vec<u8>,
            _: CompressionLevel,
        ) -> Result<Vec<u8>, CompressionFailed> {
            ZSTD_USED.store(true, Ordering::Relaxed);
            Ok(ruzstd::encoding::compress_to_vec(
                input.as_slice(),
                ruzstd::encoding::CompressionLevel::Fastest,
            ))
        }

        fn algorithm(&self) -> CertificateCompressionAlgorithm {
            CertificateCompressionAlgorithm::Zstd
        }
    }

    #[tokio::test]
    async fn brotli_profiles_decode_certificates() {
        // The P-256 covers force a retry. Chrome 115 offers the draft share initially.
        for (fingerprint, group) in [
            ("chrome_psk_shuffle", SECP256R1),
            ("chrome120", SECP256R1),
            ("edge", SECP256R1),
            ("qq", SECP256R1),
            ("chrome_pq", crate::kem::X25519_KYBER768_DRAFT00),
        ] {
            BROTLI_USED.store(false, Ordering::Relaxed);
            handshake_with_compressed_certificate(fingerprint, group, &Brotli).await;
            assert!(BROTLI_USED.load(Ordering::Relaxed), "{fingerprint}");
        }
    }

    #[tokio::test]
    async fn firefox148_decodes_zstd_certificate_with_the_reused_x25519_share() {
        handshake_with_compressed_certificate("firefox", X25519, &Zstd).await;
        assert!(ZSTD_USED.load(Ordering::Relaxed));
    }

    #[tokio::test]
    async fn psk_presets_reject_before_emitting_a_client_hello() {
        for &profile in PSK_PRESETS {
            assert!(supported(profile));
            let options = TlsClientOptions {
                client_fingerprint: Some(profile.to_owned()),
                ..Default::default()
            };
            let (carrier, mut peer) = duplex(8192);
            let Err((TlsClientError::Ca(CaError::Tls(reason)), carrier)) =
                connect(carrier, &options, "cover.example", false).await
            else {
                panic!("{profile} should reject the empty PSK");
            };
            assert_eq!(reason, "empty psk detected");
            drop(carrier);
            assert_eq!(peer.read(&mut [0]).await.unwrap(), 0);
        }
    }

    #[tokio::test]
    async fn fingerprints_without_an_ech_extension_reject_before_emitting_a_client_hello() {
        for profile in [
            "safari",
            "ios",
            "edge",
            "qq",
            "360",
            "chrome_psk_shuffle",
            "chrome_pq",
            "randomized",
        ] {
            let options = TlsClientOptions {
                client_fingerprint: Some(profile.to_owned()),
                ech: Some(EchSource::Config(Vec::new())),
                ..Default::default()
            };
            let (carrier, mut peer) = duplex(8 * 1024);
            let Err((TlsClientError::Ca(CaError::Tls(reason)), carrier)) =
                connect(carrier, &options, "private.example", false).await
            else {
                panic!("{profile} ECH should fail during fingerprint selection");
            };
            assert_eq!(
                reason,
                format!("ECH with the {profile} client fingerprint is unavailable")
            );
            drop(carrier);
            let mut received = Vec::new();
            peer.read_to_end(&mut received).await.unwrap();
            assert!(received.is_empty());
        }
    }

    async fn handshake_with_compressed_certificate(
        fingerprint: &str,
        group: &'static dyn SupportedKxGroup,
        compressor: &'static dyn CertCompressor,
    ) {
        let cert = rcgen::generate_simple_self_signed(vec!["localhost".to_owned()]).unwrap();
        let options = TlsClientOptions {
            client_fingerprint: Some(fingerprint.to_owned()),
            custom_ca_pems: vec![cert.cert.pem()],
            disable_embed_ca: true,
            ..Default::default()
        };
        let mut provider = rustls_shaped::crypto::ring::default_provider();
        provider.kx_groups = vec![group];
        let mut server = rustls_shaped::ServerConfig::builder_with_provider(Arc::new(provider))
            .with_protocol_versions(&[&rustls_shaped::version::TLS13])
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(
                vec![cert.cert.der().clone()],
                PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(cert.signing_key.serialize_der())),
            )
            .unwrap();
        server.cert_compressors = vec![compressor];
        let listener = std::net::TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let address = listener.local_addr().unwrap();
        let peer = tokio::task::spawn_blocking(move || {
            let (socket, _) = listener.accept().unwrap();
            socket
                .set_read_timeout(Some(std::time::Duration::from_secs(5)))
                .unwrap();
            let connection = rustls_shaped::ServerConnection::new(Arc::new(server)).unwrap();
            let mut stream = rustls_shaped::StreamOwned::new(connection, socket);
            let mut payload = [0];
            stream.read_exact(&mut payload).unwrap();
            assert_eq!(
                stream.conn.negotiated_key_exchange_group().unwrap().name(),
                group.name()
            );
            stream.write_all(&payload).unwrap();
            stream.flush().unwrap();
        });
        let socket = tokio::net::TcpStream::connect(address).await.unwrap();
        let mut client = connect(socket, &options, "localhost", false).await.unwrap();
        client.write_all(&[42]).await.unwrap();
        assert_eq!(client.read_u8().await.unwrap(), 42);
        peer.await.unwrap();
    }

    #[tokio::test]
    async fn exchanges_application_data_after_client_half_close() {
        let certified = rcgen::generate_simple_self_signed(vec!["localhost".to_owned()]).unwrap();
        let certificate = certified.cert.pem();
        let key = certified.signing_key.serialize_pem();
        let config = crate::ca::build_server_config(
            certificate.as_bytes(),
            key.as_bytes(),
            vec![b"h2".to_vec()],
        )
        .unwrap();
        let options = TlsClientOptions {
            client_fingerprint: Some("safari16".to_owned()),
            custom_ca_pems: vec![certificate],
            disable_embed_ca: true,
            ..Default::default()
        };
        let (client, server) = duplex(8 * 1024);
        let (client, server) = tokio::join!(
            connect(client, &options, "localhost", false),
            TlsAcceptor::from(config).accept(server),
        );
        let mut client = client.unwrap_or_else(|(error, _)| panic!("Safari TLS: {error}"));
        let mut server = server.unwrap();
        assert_eq!(client.alpn_protocol(), Some(b"h2".as_slice()));
        tokio::join!(
            async {
                let outgoing = [42; 32 * 1024];
                client.write_all(&outgoing).await.unwrap();
                client.shutdown().await.unwrap();
                let mut incoming = Vec::new();
                client.read_to_end(&mut incoming).await.unwrap();
                assert_eq!(incoming, b"received");
            },
            async {
                let mut incoming = Vec::new();
                server.read_to_end(&mut incoming).await.unwrap();
                assert_eq!(incoming, [42; 32 * 1024]);
                server.write_all(b"received").await.unwrap();
                server.shutdown().await.unwrap();
            },
        );
    }
}
