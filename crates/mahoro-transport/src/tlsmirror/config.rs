use std::fmt;
use std::io;
use std::time::Duration;

use mahoro_common::structure::{DynValue, StructureDecoder};

use super::{MirrorConfig, decode_primary_key};

#[derive(Clone, PartialEq, Eq)]
pub struct CarrierOptions {
    primary_key: String,
    explicit_nonce_cipher_suites: Vec<u16>,
    padding: bool,
    sequence_watermark: bool,
    delay_base: u64,
    delay_range: u64,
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
    pub fn decode(fields: &StructureDecoder<'_>) -> Result<Self, String> {
        let boolean = |fields: &StructureDecoder<'_>, key| {
            fields
                .get_bool_opt(key)
                .map(Option::unwrap_or_default)
                .map_err(|error| error.to_string())
        };
        let delay = map_field(fields, "defer-instance-derived-write-time")?;
        let delay_value = |key| -> Result<u64, String> {
            let Some(delay) = &delay else {
                return Ok(0);
            };
            delay
                .get_u64_opt(key)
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
            delay_base: delay_value("base-nanoseconds")?,
            delay_range: delay_value("uniform-random-multiplier-nanoseconds")?,
        })
    }

    #[must_use]
    pub fn enabled(&self) -> bool {
        !self.primary_key.is_empty()
    }

    pub fn connection_config(&self) -> io::Result<MirrorConfig> {
        let primary_key = decode_primary_key(&self.primary_key)?;
        let random = if self.delay_range == 0 {
            0
        } else {
            rand::random_range(0..self.delay_range)
        };
        let delay = self.delay_base.wrapping_add(random) as i64;
        Ok(MirrorConfig {
            primary_key,
            explicit_nonce_cipher_suites: self.explicit_nonce_cipher_suites.clone(),
            padding: self.padding,
            sequence_watermark: self.sequence_watermark,
            first_write_delay: Duration::from_nanos(delay.max(0) as u64),
        })
    }
}

fn map_field<'a>(
    fields: &StructureDecoder<'a>,
    key: &str,
) -> Result<Option<StructureDecoder<'a>>, String> {
    match fields.get(key) {
        None | Some(DynValue::Null) => Ok(None),
        Some(DynValue::Map(map)) => Ok(Some(StructureDecoder::new_proxy_or_inbound(map))),
        Some(_) => Err(format!("'{key}' is not a map")),
    }
}
