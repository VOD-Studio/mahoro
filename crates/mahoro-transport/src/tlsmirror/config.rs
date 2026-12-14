use std::fmt;
use std::io;
use std::time::Duration;

use mahoro_common::structure::{DynValue, StructureDecoder};

use super::{MirrorConfig, decode_primary_key};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EnrollmentOptions {
    pub primary_ingress_outbound: String,
    pub primary_egress_outbound: String,
}

impl EnrollmentOptions {
    pub fn decode(fields: &StructureDecoder<'_>) -> Result<Option<Self>, String> {
        let Some(options) = map_field(fields, "connection-enrolment")? else {
            return Ok(None);
        };
        let text = |key| {
            options
                .get_string_opt(key)
                .map(Option::unwrap_or_default)
                .map_err(|error| error.to_string())
        };
        Ok(Some(Self {
            primary_ingress_outbound: text("primary-ingress-outbound")?,
            primary_egress_outbound: text("primary-egress-outbound")?,
        }))
    }
}

#[derive(Clone, PartialEq, Eq)]
pub struct CarrierOptions {
    primary_key: String,
    explicit_nonce_cipher_suites: Vec<u16>,
    padding: bool,
    sequence_watermark: bool,
    delay: TimeSpec,
}

impl fmt::Debug for CarrierOptions {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("TLSMirror")
            .field("padding", &self.padding)
            .field("sequence_watermark", &self.sequence_watermark)
            .finish_non_exhaustive()
    }
}

impl CarrierOptions {
    /// Build a carrier after the listener has checked all nested fields.
    #[must_use]
    pub fn new(
        primary_key: String,
        explicit_nonce_cipher_suites: Vec<u16>,
        padding: bool,
        sequence_watermark: bool,
        delay_base_ns: u64,
        delay_range_ns: u64,
    ) -> Self {
        Self {
            primary_key,
            explicit_nonce_cipher_suites,
            padding,
            sequence_watermark,
            delay: TimeSpec {
                base: delay_base_ns,
                range: delay_range_ns,
            },
        }
    }

    pub fn decode(fields: &StructureDecoder<'_>) -> Result<Self, String> {
        let boolean = |fields: &StructureDecoder<'_>, key| {
            fields
                .get_bool_opt(key)
                .map(Option::unwrap_or_default)
                .map_err(|error| error.to_string())
        };
        Ok(Self {
            primary_key: fields
                .get_string_opt("primary-key")
                .map_err(|error| error.to_string())?
                .unwrap_or_default(),
            explicit_nonce_cipher_suites: fields
                .get_u16_slice_opt("explicit-nonce-ciphersuites")
                .map_err(|error| error.to_string())?
                .unwrap_or_default(),
            padding: map_field(fields, "transport-layer-padding")?
                .map(|padding| boolean(&padding, "enabled"))
                .transpose()?
                .unwrap_or_default(),
            sequence_watermark: boolean(fields, "sequence-watermarking-enabled")?,
            delay: TimeSpec::decode(fields, "defer-instance-derived-write-time")?,
        })
    }

    #[must_use]
    pub fn enabled(&self) -> bool {
        !self.primary_key.is_empty()
    }

    pub fn connection_config(&self) -> io::Result<MirrorConfig> {
        let primary_key = self.primary_key()?;
        Ok(MirrorConfig {
            primary_key,
            explicit_nonce_cipher_suites: self.explicit_nonce_cipher_suites.clone(),
            padding: self.padding,
            sequence_watermark: self.sequence_watermark,
            first_write_delay: self.delay.sample(),
        })
    }

    pub fn primary_key(&self) -> io::Result<[u8; 32]> {
        decode_primary_key(&self.primary_key)
    }
}

#[derive(Clone, Copy, Default, PartialEq, Eq)]
pub(super) struct TimeSpec {
    base: u64,
    range: u64,
}

impl TimeSpec {
    pub(super) fn decode(fields: &StructureDecoder<'_>, key: &str) -> Result<Self, String> {
        let Some(options) = map_field(fields, key)? else {
            return Ok(Self::default());
        };
        let number = |key| {
            options
                .get_u64_opt(key)
                .map(Option::unwrap_or_default)
                .map_err(|error| error.to_string())
        };
        Ok(Self {
            base: number("base-nanoseconds")?,
            range: number("uniform-random-multiplier-nanoseconds")?,
        })
    }

    pub(super) fn sample(self) -> Duration {
        let random = if self.range == 0 {
            0
        } else {
            rand::random_range(0..self.range)
        };
        let delay = self.base.wrapping_add(random) as i64;
        Duration::from_nanos(delay.max(0) as u64)
    }
}

pub(super) fn map_field<'a>(
    fields: &StructureDecoder<'a>,
    key: &str,
) -> Result<Option<StructureDecoder<'a>>, String> {
    match fields.get(key) {
        None | Some(DynValue::Null) => Ok(None),
        Some(DynValue::Map(map)) => Ok(Some(StructureDecoder::new_proxy_or_inbound(map))),
        Some(_) => Err(format!("'{key}' is not a map")),
    }
}
