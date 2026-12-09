use std::io;

use mahoro_common::structure::{DynValue, StructureDecoder};
use mahoro_tls::client::TlsClientOptions;
use mahoro_transport::tlsmirror::{self as transport, CarrierOptions};

use super::{configured_browser_fingerprint, ech};
use crate::adapter::{BoxedStream, DialContext};

#[derive(Debug)]
pub(super) struct Client {
    carrier: CarrierOptions,
    enrolment: bool,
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
        let enrolment = match options.get("connection-enrolment") {
            None | Some(DynValue::Null) => false,
            Some(DynValue::Map(_)) => true,
            Some(_) => return Err("'connection-enrolment' is not a map".to_owned()),
        };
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
            embedded_traffic,
            browser_fingerprint: configured_browser_fingerprint(fields)?,
        }))
    }

    pub(super) async fn connect(
        &self,
        stream: BoxedStream,
        options: &TlsClientOptions,
        server: &str,
        ctx: &DialContext,
    ) -> io::Result<BoxedStream> {
        let config = self.carrier.connection_config()?;
        for (active, feature) in [
            (self.enrolment, "connection enrolment"),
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
        Ok(Box::new(stream))
    }
}
