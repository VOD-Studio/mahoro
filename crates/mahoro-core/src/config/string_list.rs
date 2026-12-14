//! Formatting shared by hosts and DNS policy values (Go utils.ToStringSlice).

use std::borrow::Cow;

use mahoro_common::structure::DynValue;

pub(crate) const INVALID_VALUE: &str = "value format error, must be string or array";

pub(crate) fn format_items(items: &[DynValue]) -> Vec<Cow<'_, str>> {
    items
        .iter()
        .map(|item| go_format(item, Verb::Value))
        .collect()
}

pub(crate) fn format_string(value: &DynValue) -> Cow<'_, str> {
    go_format(value, Verb::String)
}

#[derive(Clone, Copy)]
enum Verb {
    Value,
    String,
}

fn go_format(value: &DynValue, verb: Verb) -> Cow<'_, str> {
    let (kind, text) = match value {
        DynValue::String(value) => return Cow::Borrowed(value),
        DynValue::ByteString(bytes) => return String::from_utf8_lossy(bytes),
        DynValue::Null => return Cow::Borrowed("<nil>"),
        DynValue::Bool(value) => ("bool", value.to_string()),
        DynValue::Int(value) => {
            let kind = if isize::try_from(*value).is_ok() {
                "int"
            } else {
                "int64"
            };
            (kind, value.to_string())
        }
        DynValue::Uint(value) => {
            let kind = if isize::try_from(*value).is_ok() {
                "int"
            } else {
                "uint64"
            };
            (kind, value.to_string())
        }
        DynValue::Float(value) => ("float64", go_float(*value)),
        DynValue::Seq(values) => {
            let elements = values
                .iter()
                .map(|value| go_format(value, verb))
                .collect::<Vec<_>>();
            return Cow::Owned(format!("[{}]", elements.join(" ")));
        }
        DynValue::Map(entries) => {
            let mut entries = entries.iter().collect::<Vec<_>>();
            entries.sort_unstable_by_key(|(key, _)| *key);
            let elements = entries
                .into_iter()
                .map(|(key, value)| format!("{key}:{}", go_format(value, verb)))
                .collect::<Vec<_>>();
            return Cow::Owned(format!("map[{}]", elements.join(" ")));
        }
    };
    Cow::Owned(match verb {
        Verb::Value => text,
        Verb::String => format!("%!s({kind}={text})"),
    })
}

fn go_float(value: f64) -> String {
    if value.is_infinite() {
        return if value.is_sign_positive() {
            "+Inf"
        } else {
            "-Inf"
        }
        .to_owned();
    }
    if value.is_nan() || value == 0.0 || (1e-4..1e6).contains(&value.abs()) {
        return value.to_string();
    }
    let formatted = format!("{value:e}");
    let (mantissa, exponent) = formatted.split_once('e').expect("scientific exponent");
    let exponent = exponent.parse::<i32>().expect("numeric exponent");
    format!("{mantissa}e{exponent:+03}")
}
