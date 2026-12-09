use std::io;
use std::sync::{Arc, OnceLock, Weak};
use std::time::Duration;

use mahoro_common::metadata::{InboundType, Metadata};
use mahoro_common::structure::{DynValue, StructureDecoder};
use mahoro_tls::client::TlsClientOptions;
use mahoro_transport::tlsmirror::enrollment;
use mahoro_transport::tlsmirror::{self as transport, CarrierOptions, EnrollmentOptions};
use tokio::time::timeout;

use super::{VmessAdapter, configured_browser_fingerprint, ech};
use crate::adapter::{BoxedStream, DialContext, EnrollmentDial, ProxyAdapter};

#[derive(Debug)]
pub(super) struct Client {
    carrier: CarrierOptions,
    enrolment: Option<EnrollmentOptions>,
    adapter: OnceLock<Weak<VmessAdapter>>,
    embedded_traffic: bool,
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
        let embedded_traffic = match options.get("embedded-traffic-generator") {
            None | Some(DynValue::Null) => false,
            Some(DynValue::Map(map)) => {
                match StructureDecoder::new_proxy_or_inbound(map).get("steps") {
                    None | Some(DynValue::Null) => false,
                    Some(DynValue::Seq(steps)) => !steps.is_empty(),
                    Some(_) => {
                        return Err("'embedded-traffic-generator.steps' is not a slice".to_owned());
                    }
                }
            }
            Some(_) => return Err("'embedded-traffic-generator' is not a map".to_owned()),
        };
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
        for (active, feature) in [
            (self.embedded_traffic, "embedded traffic generator"),
            (self.browser_fingerprint, "client fingerprint"),
        ] {
            if active {
                return Err(io::Error::new(
                    io::ErrorKind::Unsupported,
                    format!("TLSMirror {feature} is unavailable"),
                ));
            }
        }
        let options = ech::resolve(options, server, ctx).await?;
        let stream = transport::dial(stream, &options, server, config).await?;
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
