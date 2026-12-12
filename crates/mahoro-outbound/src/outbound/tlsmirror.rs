use std::io;
use std::sync::{Arc, OnceLock, Weak};
use std::time::Duration;

use mahoro_common::metadata::{InboundType, Metadata};
use mahoro_common::structure::{DynValue, StructureDecoder};
use mahoro_tls::client::TlsClientOptions;
use mahoro_transport::tlsmirror::enrollment;
use mahoro_transport::tlsmirror::{
    self as transport, CarrierOptions, EnrollmentOptions, TrafficGenerator,
};
use tokio::time::timeout;

use super::{VmessAdapter, configured_browser_fingerprint, ech};
use crate::adapter::{BoxedStream, DialContext, EnrollmentDial, ProxyAdapter};

#[derive(Debug)]
pub(super) struct Client {
    carrier: CarrierOptions,
    enrolment: Option<EnrollmentOptions>,
    adapter: OnceLock<Weak<VmessAdapter>>,
    embedded_traffic: Option<Arc<TrafficGenerator>>,
    browser_fingerprint: bool,
}

impl Client {
    pub(super) fn decode(fields: &StructureDecoder<'_>) -> Result<Option<Self>, String> {
        let options = match fields.get("tlsmirror-opts") {
            None | Some(DynValue::Null) => return Ok(None),
            Some(DynValue::Map(map)) => StructureDecoder::new_proxy_or_inbound(map),
            Some(_) => return Err("'tlsmirror-opts' is not a map".to_owned()),
        };
        let carrier = CarrierOptions::decode(&options)?;
        let enrolment = EnrollmentOptions::decode(&options)?;
        let embedded_traffic = TrafficGenerator::decode(&options)?.map(Arc::new);
        if !carrier.enabled() {
            return Ok(None);
        }
        Ok(Some(Self {
            carrier,
            enrolment,
            adapter: OnceLock::new(),
            embedded_traffic,
            browser_fingerprint: configured_browser_fingerprint(fields)?,
        }))
    }

    pub(super) fn bind_adapter(&self, adapter: &Arc<VmessAdapter>) {
        if self.enrolment.is_some() {
            let _ = self.adapter.set(Arc::downgrade(adapter));
        }
    }

    pub(super) async fn connect(
        &self,
        stream: BoxedStream,
        options: &TlsClientOptions,
        server: &str,
        ctx: &DialContext,
    ) -> io::Result<BoxedStream> {
        let config = self.carrier.connection_config()?;
        let enrolment = self.enrolment.as_ref().map(|options| EnrollmentDial {
            identifier: enrollment::server_identifier(&config.primary_key),
            block_loopback: !options.primary_egress_outbound.is_empty(),
        });
        if let (Some(current), Some(control)) = (enrolment, ctx.enrollment)
            && control.block_loopback
            && control.identifier == current.identifier
        {
            return Err(io::Error::other(
                "tlsmirror: loopback protection refused dialing to self",
            ));
        }
        if self.browser_fingerprint
            && !options
                .client_fingerprint
                .as_deref()
                .is_some_and(mahoro_tls::fingerprint::supported)
        {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "TLSMirror client fingerprint is unavailable",
            ));
        }
        let mut options = ech::resolve(options, server, ctx).await?;
        let roots = ctx.custom_trust_certificates();
        if !roots.is_empty() {
            options.to_mut().custom_ca_pems.extend_from_slice(roots);
        }
        let stream = transport::dial_with_traffic(
            stream,
            &options,
            server,
            config,
            self.embedded_traffic.clone(),
        )
        .await?;
        if let Some(control) = enrolment
            && ctx.enrollment.is_none()
        {
            let randoms = stream.handshake_randoms()?;
            let adapter = self.adapter.get().and_then(Weak::upgrade).ok_or_else(|| {
                io::Error::other("tlsmirror: connection enrolment requires an enrollment dialer")
            })?;
            let mut context = ctx.without_brutal_socket().into_owned();
            context.enrollment = Some(control);
            let target = Metadata {
                inbound_type: InboundType::Inner,
                host: enrollment::server_host(&control.identifier),
                dst_port: 80,
                ..Default::default()
            };
            timeout(Duration::from_secs(30), async {
                let request = adapter.dial_tcp(&target, &context).await?;
                enrollment::verify(request, &control.identifier, randoms).await
            })
            .await??;
        }
        Ok(Box::new(stream))
    }
}
