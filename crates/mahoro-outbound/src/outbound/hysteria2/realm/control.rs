use std::io;
use std::net::SocketAddr;

use mahoro_dns::resolver::IpFamily;
use mahoro_net::dialer::DialOptions;
use mahoro_tls::client::TlsClient;
use mahoro_transport::hysteria2::realm::ControlClient;

use super::{ClientKeyFiles, PunchMetadata, RealmConfig};
use crate::adapter::{BoxedStream, DialContext, DirectIpPreference};
use crate::outbound::resolve_target_addrs;

pub(super) async fn connect(
    config: &RealmConfig,
    context: &DialContext,
    options: &DialOptions,
    preference: DirectIpPreference,
    local: &[SocketAddr],
) -> io::Result<(Vec<SocketAddr>, PunchMetadata)> {
    let mut tls = ClientKeyFiles::tls_options(&config.tls, config.client_files.as_ref())
        .await?
        .into_owned();
    tls.custom_ca_pems
        .extend_from_slice(context.custom_trust_certificates());
    let tls = TlsClient::new(&tls).map_err(io::Error::other)?;
    let dial = context.without_brutal_socket().into_owned();
    let options = options.clone();
    let client = ControlClient::new(
        &config.server_url,
        &config.id,
        &config.token,
        move || tls.clone(),
        move |host, port| {
            let dial = dial.clone();
            let options = options.clone();
            async move {
                let tcp: BoxedStream = match dial.dial_via_proxy(&host, port).await? {
                    Some(stream) => stream,
                    None => {
                        let mut addresses =
                            resolve_target_addrs(&host, None, port, dial.resolver.proxy_server())
                                .await?;
                        if let Some(family) = preference.only()
                            && host.parse::<std::net::IpAddr>().is_err()
                        {
                            addresses
                                .retain(|address| address.is_ipv4() == (family == IpFamily::V4));
                        }
                        let stream = if let Some(prefer) = preference.preferred() {
                            dial.dialer
                                .dial_tcp_preferred(
                                    &addresses,
                                    prefer == IpFamily::V6,
                                    Some(&options),
                                )
                                .await?
                        } else {
                            dial.dialer
                                .dial_tcp_dual_stack(&addresses, Some(&options))
                                .await?
                        };
                        Box::new(stream)
                    }
                };
                Ok(tcp)
            }
        },
    );
    let reply = client.connect(local).await?;
    Ok((reply.addresses, reply.metadata))
}
