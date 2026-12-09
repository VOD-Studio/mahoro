use std::fmt;

use mahoro_common::structure::{DynValue, StructureDecoder};

use super::super::config::{TimeSpec, map_field};

#[derive(Clone)]
pub struct TrafficGenerator {
    pub(super) steps: Vec<Step>,
}

impl fmt::Debug for TrafficGenerator {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("TLSMirrorTrafficGenerator")
            .field("steps", &self.steps.len())
            .finish()
    }
}

#[derive(Clone, Default)]
pub(super) struct Step {
    pub host: String,
    pub path: String,
    pub method: String,
    pub headers: Vec<Header>,
    pub next: Vec<Transfer>,
    pub ready: bool,
    pub wait: TimeSpec,
    pub continue_downloading: bool,
}

#[derive(Clone, Default)]
pub(super) struct Header {
    pub name: String,
    pub value: String,
    pub values: Vec<String>,
}

#[derive(Clone, Default)]
pub(super) struct Transfer {
    pub weight: i32,
    pub location: i64,
}

impl TrafficGenerator {
    pub fn decode(fields: &StructureDecoder<'_>) -> Result<Option<Self>, String> {
        let Some(options) = map_field(fields, "embedded-traffic-generator")? else {
            return Ok(None);
        };
        let steps = decode_sequence(&options, "steps", Step::decode)?;
        Ok((!steps.is_empty()).then_some(Self { steps }))
    }
}

impl Step {
    fn decode(fields: &StructureDecoder<'_>) -> Result<Self, String> {
        let flag = |key| {
            fields
                .get_bool_opt(key)
                .map(Option::unwrap_or_default)
                .map_err(|error| error.to_string())
        };
        // The Go carrier recalls the generator only as part of closing the stream.
        // Closing the Rust stream cancels its generator and any pending downloads.
        flag("connection-recall-exit")?;
        text(fields, "name")?;
        Ok(Self {
            host: text(fields, "host")?,
            path: text(fields, "path")?,
            method: text(fields, "method")?,
            headers: decode_sequence(fields, "headers", Header::decode)?,
            next: decode_sequence(fields, "next-step", Transfer::decode)?,
            ready: flag("connection-ready")?,
            wait: TimeSpec::decode(fields, "wait-time")?,
            continue_downloading: flag("h2-do-not-wait-for-download-finish")?,
        })
    }
}

impl Header {
    fn decode(fields: &StructureDecoder<'_>) -> Result<Self, String> {
        sequence(fields, "values")?;
        Ok(Self {
            name: text(fields, "name")?,
            value: text(fields, "value")?,
            values: fields
                .get_string_slice_opt("values")
                .map_err(|error| error.to_string())?
                .unwrap_or_default(),
        })
    }
}

impl Transfer {
    fn decode(fields: &StructureDecoder<'_>) -> Result<Self, String> {
        let integer = |key| {
            fields
                .get_i64_opt(key)
                .map(Option::unwrap_or_default)
                .map_err(|error| error.to_string())
        };
        let weight = integer("weight")?;
        let weight = if matches!(fields.get("weight"), Some(DynValue::String(_))) {
            i32::try_from(weight).map_err(|_| "'weight' exceeds the 32-bit range".to_owned())?
        } else {
            weight as i32
        };
        Ok(Self {
            weight,
            location: integer("goto-location")?,
        })
    }
}

fn text(fields: &StructureDecoder<'_>, key: &str) -> Result<String, String> {
    fields
        .get_string_opt(key)
        .map(Option::unwrap_or_default)
        .map_err(|error| error.to_string())
}

fn sequence<'a>(fields: &StructureDecoder<'a>, key: &str) -> Result<&'a [DynValue], String> {
    match fields.get(key) {
        None | Some(DynValue::Null) => Ok(&[]),
        Some(DynValue::Seq(items)) => Ok(items),
        Some(_) => Err(format!("'{key}' is not a slice")),
    }
}

fn decode_sequence<T: Default>(
    fields: &StructureDecoder<'_>,
    key: &str,
    decode: impl Fn(&StructureDecoder<'_>) -> Result<T, String>,
) -> Result<Vec<T>, String> {
    sequence(fields, key)?
        .iter()
        .enumerate()
        .map(|(index, item)| match item {
            DynValue::Null => Ok(T::default()),
            DynValue::Map(map) => decode(&StructureDecoder::new_proxy_or_inbound(map))
                .map_err(|error| format!("{key}[{index}]: {error}")),
            _ => Err(format!("'{key}[{index}]' is not a map")),
        })
        .collect()
}
