use std::io;
use std::sync::Arc;

use mahoro_common::metadata::Metadata;
use mahoro_transport::hysteria::PATH_MTU_DISCOVERY_AVAILABLE;
use mahoro_transport::shadowquic::CongestionOptions;
use mahoro_transport::trusttunnel::HealthConnector;
use mahoro_transport::trusttunnel::quic::{client_endpoint_config, client_transport_config};
use mahoro_transport::xhttp::QuicDialed;
use quinn_jls::ClientConfig;
use quinn_jls::congestion::ControllerSwitch;
use quinn_jls::crypto::rustls::{QuicClientConfig, mihomo_quic_provider};
use quinn_jls::rustls::client::Resumption;
use tokio::time::timeout;

use super::ServerEndpoint;
use crate::adapter::{DialContext, PooledDialContext, resolve_direct_udp_target};
use crate::outbound::{ClientKeyFiles, ech, quic_socket};

impl ServerEndpoint {
    pub(super) async fn dial_quic(
        &self,
        context: &DialContext,
        congestion: Option<CongestionOptions>,
    ) -> io::Result<QuicDialed> {
        let mut dial_options = context.dialer.default_options().clone();
        dial_options.interface_name = self.interface.clone().or(dial_options.interface_name);
        dial_options.routing_mark = self.routing_mark.or(dial_options.routing_mark);
        timeout(dial_options.connect_timeout, async {
            let options = ech::resolve(&self.tls, &self.server, context).await?;
            let mut options = ClientKeyFiles::tls_options(&options, self.key_files.as_ref())
                .await?
                .into_owned();
            options.alpn = vec!["h3".to_owned()];
            options
                .custom_ca_pems
                .extend_from_slice(context.custom_trust_certificates());
            let server_name = options.server_name.as_deref().unwrap_or(&self.server);
            let mut tls = mahoro_tls::quic::client_config(&options, mihomo_quic_provider())
                .map_err(io::Error::other)?;
            tls.resumption = Resumption::disabled();
            let crypto = QuicClientConfig::try_from(tls).map_err(io::Error::other)?;
            let mut config = ClientConfig::new(Arc::new(crypto));
            let mut transport = client_transport_config();
            let controller = congestion.map(|congestion| {
                let switch = ControllerSwitch::default();
                transport.congestion_controller_switch(switch.clone());
                (congestion, switch)
            });
            config.transport_config(Arc::new(transport));
            let peer = resolve_direct_udp_target(
                context.resolver.proxy_server(),
                &Metadata {
                    host: self.server.clone(),
                    dst_ip: self.server.parse().ok(),
                    dst_port: self.port,
                    ..Default::default()
                },
                self.preference,
            )
            .await?;
            let endpoint = quic_socket::open_endpoint_config(
                context,
                peer,
                &dial_options,
                None,
                client_endpoint_config(),
                PATH_MTU_DISCOVERY_AVAILABLE,
            )
            .await?;
            let connection = endpoint
                .connect_with(config, peer, server_name)
                .map_err(io::Error::other)?
                .await
                .map_err(io::Error::other)?;
            if let Some((congestion, switch)) = controller {
                congestion.select(&switch);
            }
            Ok(QuicDialed {
                connection,
                endpoint,
                peer: Some(peer.ip().to_canonical()),
            })
        })
        .await?
    }

    pub(super) fn quic_health_connector(
        self: &Arc<Self>,
        context: &DialContext,
        congestion: Option<CongestionOptions>,
    ) -> HealthConnector<QuicDialed> {
        let server = self.clone();
        let route = PooledDialContext::new(context);
        Arc::new(move || {
            let server = server.clone();
            let context = route.context();
            Box::pin(async move { server.dial_quic(&context, congestion).await })
        })
    }
}
