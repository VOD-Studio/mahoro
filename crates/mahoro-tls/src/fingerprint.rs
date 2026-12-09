//! Browser ClientHello profiles for the shaped TLS client.

use std::sync::Arc;

use rustls_shaped::client::{
    ClientHelloAdvertisedCipherSuites, ClientHelloAdvertisedSupportedGroups,
    ClientHelloAdvertisedSupportedVersions, ClientHelloAlpnProtocols, ClientHelloContext,
    ClientHelloCustomizer, ClientHelloExactExtension, ClientHelloExactExtensions,
    ClientHelloExtensionOrder, ClientHelloForcedExtensions, ClientHelloGreaseExtension,
    ClientHelloGreasePlan, ClientHelloKeySharePlan, ClientHelloPaddingPlan, ClientHelloPlan,
    ClientHelloRawKeyShare, ClientHelloRawKeyShares, Resumption,
};
use rustls_shaped::pki_types::ServerName;
use rustls_shaped::{CipherSuite, ClientConnection, Error, NamedGroup, ProtocolVersion};
use tokio::io::{AsyncRead, AsyncWrite};

use crate::ca::CaError;
use crate::client::{TlsClientError, TlsClientOptions};
use crate::client_hello::shaped_client_config;
pub use crate::shaped_stream::ShapedStream;

#[must_use]
pub fn supported(name: &str) -> bool {
    name == "safari16"
}

/// Connects with the browser preset chosen in `TlsClientOptions::client_fingerprint`.
pub async fn connect<IO>(
    carrier: IO,
    options: &TlsClientOptions,
    host: &str,
    sequence_nonces: bool,
) -> Result<ShapedStream<IO>, TlsClientError>
where
    IO: AsyncRead + AsyncWrite + Unpin,
{
    let profile = options.client_fingerprint.as_deref().unwrap_or_default();
    if !supported(profile) {
        return Err(
            CaError::Tls(format!("TLS client fingerprint {profile:?} is unavailable")).into(),
        );
    }
    if options.ech.is_some() {
        return Err(CaError::Tls(
            "ECH with the safari16 client fingerprint is unavailable".to_owned(),
        )
        .into());
    }
    let provider = if sequence_nonces {
        crate::tls12_sequence::shaped_provider()
    } else {
        Arc::new(rustls_shaped::crypto::ring::default_provider())
    };
    let mut config = shaped_client_config(options, provider, rustls_shaped::DEFAULT_VERSIONS)?;
    config.cert_decompressors = rustls_shaped::compress::default_cert_decompressors().to_vec();
    config.resumption = Resumption::disabled();
    config.client_hello_customizer = Some(Arc::new(Safari16));
    let name = options
        .server_name
        .as_deref()
        .filter(|name| !name.is_empty())
        .unwrap_or(host);
    let name = ServerName::try_from(name.to_owned())
        .map_err(|_| TlsClientError::InvalidServerName(name.to_owned()))?;
    let connection = ClientConnection::new(Arc::new(config), name)
        .map_err(|error| CaError::Tls(error.to_string()))?;
    Ok(ShapedStream::connect(carrier, connection).await?)
}

#[derive(Debug)]
struct Safari16;

impl ClientHelloCustomizer for Safari16 {
    fn build_client_hello_plan(
        &self,
        context: ClientHelloContext<'_>,
    ) -> Result<Option<ClientHelloPlan>, Error> {
        // Cipher suites, signature schemes and extension order from Mihomo's
        // pinned uTLS HelloSafari_16_0 preset (transport and record fixtures).
        let mut random = [0; 5];
        getrandom::fill(&mut random).map_err(|error| Error::General(error.to_string()))?;
        let [suite, extension, group, versions, end] = random.map(grease);
        let end = if end == extension {
            grease(random[4].wrapping_add(1))
        } else {
            end
        };
        let last = if matches!(context.server_name, ServerName::DnsName(_)) {
            13
        } else {
            12
        };
        let grease = ClientHelloGreasePlan::new(suite)?
            .with_cipher_suite_position(0)
            .with_extension(ClientHelloGreaseExtension::new(extension, 0, Vec::new())?)?
            .with_extension(ClientHelloGreaseExtension::new(end, last, vec![0])?)?;
        let cipher_suites = [
            0x1301, 0x1302, 0x1303, 0xc02c, 0xc02b, 0xcca9, 0xc030, 0xc02f, 0xcca8, 0xc00a, 0xc009,
            0xc014, 0xc013, 0x009d, 0x009c, 0x0035, 0x002f, 0xc008, 0xc012, 0x000a,
        ];
        let signatures: [u16; 11] = [
            0x0403, 0x0804, 0x0401, 0x0503, 0x0203, 0x0805, 0x0805, 0x0501, 0x0806, 0x0601, 0x0201,
        ];
        // Safari advertises legacy SHA-1 signatures. Keep the wire list without
        // changing the certificate verifier's set of accepted algorithms.
        let mut signature_body = ((signatures.len() * 2) as u16).to_be_bytes().to_vec();
        signature_body.extend(signatures.into_iter().flat_map(u16::to_be_bytes));
        let exact = ClientHelloExactExtensions::try_from(vec![ClientHelloExactExtension::new(
            13,
            signature_body,
        )?])?;
        let order = vec![0, 23, 65281, 10, 11, 16, 5, 13, 18, 51, 45, 43, 27, 21];
        let forced = ClientHelloForcedExtensions::new()
            .with_renegotiation_info_empty()
            .with_signed_certificate_timestamp_empty();
        let groups = [group, 29, 23, 24, 25];
        let versions = [versions, 0x0304, 0x0303, 0x0302, 0x0301];
        let shares = ClientHelloRawKeyShares::try_from(vec![ClientHelloRawKeyShare::new_at(
            0,
            NamedGroup::from(group),
            vec![0],
        )?])?;
        Ok(Some(
            ClientHelloPlan::new()
                .with_advertised_cipher_suites(ClientHelloAdvertisedCipherSuites::try_from(
                    cipher_suites
                        .into_iter()
                        .map(CipherSuite::from)
                        .collect::<Vec<_>>(),
                )?)
                .with_exact_extensions(exact)
                .with_extension_order(ClientHelloExtensionOrder::try_from(order)?)
                .with_forced_extensions(forced)
                .with_alpn_protocols(ClientHelloAlpnProtocols::try_from(vec![
                    b"h2".to_vec(),
                    b"http/1.1".to_vec(),
                ])?)
                .with_advertised_supported_groups(ClientHelloAdvertisedSupportedGroups::try_from(
                    groups.into_iter().map(NamedGroup::from).collect::<Vec<_>>(),
                )?)
                .with_advertised_supported_versions(
                    ClientHelloAdvertisedSupportedVersions::try_from(
                        versions
                            .into_iter()
                            .map(ProtocolVersion::from)
                            .collect::<Vec<_>>(),
                    )?,
                )
                .with_key_share_plan(ClientHelloKeySharePlan::try_from(vec![NamedGroup::X25519])?)
                .with_raw_key_shares(shares)
                .with_grease(grease)
                .with_padding(ClientHelloPaddingPlan::boringssl(0)?),
        ))
    }
}

fn grease(byte: u8) -> u16 {
    u16::from_be_bytes([(byte << 4) | 0x0a; 2])
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt, duplex};
    use tokio_rustls::TlsAcceptor;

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
        let mut client = client.unwrap_or_else(|error| panic!("Safari TLS: {error}"));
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
