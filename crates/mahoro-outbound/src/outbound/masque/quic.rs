use std::io;
use std::sync::Arc;
use std::time::Duration;

use mahoro_common::structure::StructureDecoder;
use mahoro_dns::resolver::IpFamily;
use mahoro_tls::masque::h3_client_config;
use mahoro_transport::masque::quic_endpoint_config;
use mahoro_transport::shadowquic::CongestionOptions;
use quinn_jls::congestion::ControllerSwitch;
use quinn_jls::crypto::rustls::{QuicClientConfig, mihomo_quic_provider};
use quinn_jls::{ClientConfig, Connection, Endpoint, TransportConfig};

use super::{Route, addresses, configure_tls, number, text};
use crate::adapter::DialContext;
use crate::outbound::quic_socket;

pub(super) struct MasqueQuic {
    server_name: Arc<str>,
    config: ClientConfig,
    congestion: Option<CongestionOptions>,
}

impl MasqueQuic {
    pub(super) fn from_config(
        fields: &StructureDecoder<'_>,
        default_sni: &str,
    ) -> Result<Self, String> {
        let (crypto, server_name) =
            configure_tls(fields, default_sni, |private, public, sni, skip| {
                let tls = h3_client_config(private, public, skip, mihomo_quic_provider())?;
                let crypto = QuicClientConfig::try_from(tls).map_err(|error| error.to_string())?;
                Ok((crypto, Arc::from(sni)))
            })?;
        let congestion = CongestionOptions::from_config(
            &text(fields, "congestion-controller")?.unwrap_or_default(),
            number(fields, "cwnd")?,
            &text(fields, "bbr-profile")?.unwrap_or_default(),
        );
        Ok(Self {
            server_name,
            config: ClientConfig::new(Arc::new(crypto)),
            congestion,
        })
    }

    pub(super) async fn connect(
        &self,
        route: &Route,
        context: &DialContext,
        discover_routed_mtu: bool,
    ) -> io::Result<(Endpoint, Connection)> {
        let options = route.dial_options(context);
        let addresses = crate::outbound::proxy_query(addresses(
            context.resolver.proxy_server(),
            &route.server,
            None,
            route.port,
            route.preference,
        ))
        .await?;
        let prefer_v6 = route
            .preference
            .preferred()
            .map(|family| family == IpFamily::V6);
        context
            .dialer
            .dial_tcp_with(&addresses, prefer_v6, |peer| {
                let context = context.clone();
                let options = options.clone();
                let sni = self.server_name.clone();
                let mut config = self.config.clone();
                let congestion = self.congestion;
                async move {
                    let mut transport = TransportConfig::default();
                    transport
                        .initial_mtu(1242)
                        .keep_alive_interval(Some(Duration::from_secs(30)))
                        .keep_alive_within_idle_timeout(true);
                    let control = congestion.map(|congestion| {
                        let control = ControllerSwitch::default();
                        transport.congestion_controller_switch(control.clone());
                        (control, congestion)
                    });
                    config.transport_config(Arc::new(transport));
                    let endpoint = quic_socket::open_endpoint_config(
                        &context,
                        peer,
                        &options,
                        None,
                        quic_endpoint_config(),
                        discover_routed_mtu,
                    )
                    .await?;
                    let connection = endpoint
                        .connect_with(config, peer, &sni)
                        .map_err(io::Error::other)?
                        .await
                        .map_err(io::Error::other)?;
                    if let Some((control, congestion)) = control {
                        congestion.select(&control);
                    }
                    Ok((endpoint, connection))
                }
            })
            .await
    }
}
