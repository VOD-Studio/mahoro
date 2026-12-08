//! YAML text used by tostring and interpolation, with the reference's block layout.

use std::cmp::Ordering;

use mahoro_common::{structure::DynValue, yaml};

use super::Result;
use super::value::scalar_text;

pub(super) fn render(value: &DynValue) -> Result<String> {
    let mut output = String::new();
    write(value, 0, &mut output)?;
    Ok(output)
}

fn write(value: &DynValue, indent: usize, output: &mut String) -> Result<()> {
    match value {
        DynValue::Map(map) if !map.is_empty() => {
            let mut entries: Vec<_> = map.iter().collect();
            entries.sort_by(|(a, _), (b, _)| yaml_key_order(a, b));
            for (index, (name, value)) in entries.into_iter().enumerate() {
                if index != 0 {
                    newline(output, indent);
                }
                output.push_str(&string_style(name)?);
                output.push(':');
                let nested = match value {
                    DynValue::Map(map) => !map.is_empty(),
                    DynValue::Seq(items) => !items.is_empty(),
                    _ => false,
                };
                if nested {
                    newline(output, indent + 4);
                } else {
                    output.push(' ');
                }
                write(value, indent + 4, output)?;
            }
        }
        DynValue::Seq(items) if !items.is_empty() => {
            for (index, value) in items.iter().enumerate() {
                if index != 0 {
                    newline(output, indent);
                }
                output.push_str("- ");
                write(value, indent + 2, output)?;
            }
        }
        DynValue::Map(_) => output.push_str("{}"),
        DynValue::Seq(_) => output.push_str("[]"),
        DynValue::Float(value) if value.is_nan() => output.push_str(".nan"),
        DynValue::Float(value) if value.is_infinite() => {
            output.push_str(if value.is_sign_negative() {
                "-.inf"
            } else {
                ".inf"
            });
        }
        DynValue::String(text) => {
            let rendered = string_style(text)?;
            for (index, part) in rendered.split('\n').enumerate() {
                if index != 0 && !part.is_empty() {
                    newline(output, indent);
                    output.push_str(part.strip_prefix("  ").unwrap_or(part));
                } else if index != 0 {
                    output.push('\n');
                } else {
                    output.push_str(part);
                }
            }
        }
        _ => output.push_str(&scalar_text(value)),
    }
    Ok(())
}

fn newline(output: &mut String, indent: usize) {
    output.push('\n');
    output.extend(std::iter::repeat_n(' ', indent));
}

fn string_style(text: &str) -> Result<String> {
    let encoded = yaml::to_string(&text).map_err(|error| error.to_string())?;
    let encoded = encoded.strip_suffix('\n').unwrap_or(&encoded);
    if !encoded.starts_with('"') || text.is_empty() || text.chars().any(char::is_control) {
        return Ok(encoded.to_owned());
    }
    let is_typed = matches!(
        yaml::from_str::<DynValue>(text),
        Ok(DynValue::Null
            | DynValue::Bool(_)
            | DynValue::Int(_)
            | DynValue::Uint(_)
            | DynValue::Float(_))
    );
    let legacy_bool = matches!(
        text.to_ascii_lowercase().as_str(),
        "y" | "yes" | "n" | "no" | "on" | "off"
    );
    let timestamp = text.as_bytes().get(0..10).is_some_and(|date| {
        date[4] == b'-'
            && date[7] == b'-'
            && date
                .iter()
                .enumerate()
                .all(|(i, ch)| matches!(i, 4 | 7) || ch.is_ascii_digit())
    });
    if is_typed || legacy_bool || timestamp {
        return Ok(encoded.to_owned());
    }
    Ok(format!("'{}'", text.replace('\'', "''")))
}

// go-yaml sorts digit runs numerically when rendering string-keyed maps.
fn yaml_key_order(left: &str, right: &str) -> Ordering {
    let a: Vec<_> = left.chars().collect();
    let b: Vec<_> = right.chars().collect();
    let mut previous_digit = false;
    for (index, (&left, &right)) in a.iter().zip(&b).enumerate() {
        if left == right {
            previous_digit = left.is_ascii_digit();
            continue;
        }
        let letters = (left.is_alphabetic(), right.is_alphabetic());
        match letters {
            (true, true) => return left.cmp(&right),
            (true, false) | (false, true) if previous_digit => return letters.1.cmp(&letters.0),
            (true, false) | (false, true) => return letters.0.cmp(&letters.1),
            _ => {}
        }
        let leading_zero = (left == '0' || right == '0')
            && a[..index]
                .iter()
                .rev()
                .take_while(|ch| ch.is_ascii_digit())
                .any(|ch| *ch != '0');
        let run = |input: &[char]| {
            let mut number = i64::from(leading_zero);
            let mut end = index;
            for ch in input[index..].iter().take_while(|ch| ch.is_ascii_digit()) {
                number = number
                    .wrapping_mul(10)
                    .wrapping_add(i64::from(u32::from(*ch) - u32::from('0')));
                end += 1;
            }
            (number, end)
        };
        return run(&a).cmp(&run(&b)).then_with(|| left.cmp(&right));
    }
    a.len().cmp(&b.len())
}
