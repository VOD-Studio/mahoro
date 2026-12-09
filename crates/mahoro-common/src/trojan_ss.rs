//! Configuration shared by the Trojan listener's `ss-option` and outbound's `ss-opts`.

use std::fmt;

use crate::structure::{DynValue, StructureDecoder};

#[derive(Clone, PartialEq, Eq)]
pub struct TrojanSsOptions {
    pub method: String,
    pub password: String,
}

impl fmt::Debug for TrojanSsOptions {
    fn fmt(&self, output: &mut fmt::Formatter<'_>) -> fmt::Result {
        output
            .debug_struct("TrojanSsOptions")
            .field("method", &self.method)
            .finish_non_exhaustive()
    }
}

impl TrojanSsOptions {
    pub fn parse(value: Option<&DynValue>, field: &str) -> Result<Option<Self>, String> {
        let mapping = match value {
            None | Some(DynValue::Null) => return Ok(None),
            Some(DynValue::Map(mapping)) => mapping,
            Some(value) => return Err(format!("'{field}' expected a map, got '{}'", kind(value))),
        };
        let decoder = StructureDecoder::new_proxy_or_inbound(mapping);
        let error = |key, expected| {
            format!(
                "'{field}.{key}' expected type '{expected}', got unconvertible type '{}'",
                decoder.get(key).map_or("nil", kind)
            )
        };
        let enabled = decoder
            .get_bool_opt("enabled")
            .map_err(|_| error("enabled", "bool"))?
            .unwrap_or(false);
        let method = decoder
            .get_string_opt("method")
            .map_err(|_| error("method", "string"))?
            .unwrap_or_default();
        let password = decoder
            .get_string_opt("password")
            .map_err(|_| error("password", "string"))?
            .unwrap_or_default();
        Ok(enabled.then_some(Self { method, password }))
    }
}

fn kind(value: &DynValue) -> &'static str {
    match value {
        DynValue::Null => "nil",
        DynValue::Bool(_) => "bool",
        DynValue::Int(_) => "int",
        DynValue::Uint(_) => "uint64",
        DynValue::Float(_) => "float64",
        DynValue::String(_) | DynValue::ByteString(_) => "string",
        DynValue::Seq(_) => "slice",
        DynValue::Map(_) => "map",
    }
}
