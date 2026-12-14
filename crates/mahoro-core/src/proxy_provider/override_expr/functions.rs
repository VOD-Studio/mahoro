use std::collections::HashSet;

use super::path::{index, sorted_entries};
use super::value::{
    as_text, contains, exact_equal, is_scalar, number, scalar_text, sort_cmp, split, truthy,
    value_type, yaml_text,
};
use super::{Definition, Expr, Result, evaluate_list};
use mahoro_common::structure::DynValue;

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) struct Function(&'static str);

impl Function {
    pub(super) fn parse(name: &str) -> Option<Self> {
        [
            "length",
            "type",
            "keys",
            "has",
            "contains",
            "select",
            "sub",
            "test",
            "split",
            "join",
            "upcase",
            "downcase",
            "trim",
            "tostring",
            "tonumber",
            "not",
            "reverse",
            "sort",
            "unique",
            "flatten",
            "any",
            "all",
            "map",
            "map_values",
            "filter",
            "to_entries",
            "from_entries",
            "with_entries",
            "any_c",
            "all_c",
        ]
        .into_iter()
        .find(|function| *function == name)
        .map(Self)
    }

    pub(super) fn evaluate(self, args: &[Expr], input: &DynValue) -> Result<Vec<DynValue>> {
        if let Some(results) = self.stream(args, input)? {
            return Ok(results);
        }
        let values = args
            .iter()
            .map(|arg| arg.single(input))
            .collect::<Result<Vec<_>>>()?;
        Ok(self
            .ordinary(
                &Arguments {
                    name: self.0,
                    values,
                },
                input,
            )?
            .into_iter()
            .collect())
    }

    fn stream(self, args: &[Expr], input: &DynValue) -> Result<Option<Vec<DynValue>>> {
        use DynValue::*;
        let name = self.0;
        let need_arguments = |description| {
            if args.is_empty() {
                Err(format!("{name} expects {description}"))
            } else {
                Ok(())
            }
        };
        let need_no_arguments = || {
            if args.is_empty() {
                Ok(())
            } else {
                Err(format!("{name} expects no arguments"))
            }
        };
        let value = match name {
            "map" | "filter" => {
                need_arguments("an expression")?;
                let values =
                    collection_values(input).map_err(|error| format!("{name}: {error}"))?;
                let mut result = Vec::new();
                if name == "map" {
                    for expression in args {
                        result.extend(expression.evaluate_inputs(&values)?);
                    }
                } else {
                    for value in values {
                        if evaluate_list(args, &value)?.iter().any(truthy) {
                            result.push(value);
                        }
                    }
                }
                Seq(result)
            }
            "map_values" => {
                need_arguments("an expression")?;
                let mut result = input.clone();
                let values: Box<dyn Iterator<Item = &mut DynValue>> = match &mut result {
                    Seq(array) => Box::new(array.iter_mut()),
                    Map(map) => Box::new(map.values_mut()),
                    _ => {
                        return Err(format!(
                            "map_values only supports arrays and mappings, got {}",
                            value_type(input)
                        ));
                    }
                };
                for value in values {
                    if let Some(first) = evaluate_list(args, value)?.into_iter().next() {
                        *value = first;
                    }
                }
                result
            }
            "to_entries" => {
                need_no_arguments()?;
                if matches!(input, Null) {
                    return Ok(Some(Vec::new()));
                }
                Seq(to_entries(input)?)
            }
            "from_entries" => {
                need_no_arguments()?;
                let Seq(entries) = input else {
                    return Err("from_entries only supports arrays".to_owned());
                };
                Map(from_entries(entries)?)
            }
            "with_entries" => {
                need_arguments("an expression")?;
                if !matches!(input, Map(_)) {
                    return Err(format!(
                        "with_entries only supports mappings, got {}",
                        value_type(input)
                    ));
                }
                let mut entries = Vec::new();
                for entry in to_entries(input)? {
                    entries.extend(evaluate_list(args, &entry)?);
                }
                Map(from_entries(&entries)?)
            }
            "any_c" | "all_c" => {
                need_arguments("a condition")?;
                let Seq(values) = input else {
                    return Err(format!(
                        "{name} only supports arrays, got {}",
                        value_type(input)
                    ));
                };
                let require_all = name == "all_c";
                for value in values {
                    if let Some(result) = evaluate_list(args, value)?.first()
                        && truthy(result) != require_all
                    {
                        return Ok(Some(vec![Bool(!require_all)]));
                    }
                }
                Bool(require_all)
            }
            _ => return Ok(None),
        };
        Ok(Some(vec![value]))
    }

    fn ordinary(self, args: &Arguments<'_>, input: &DynValue) -> Result<Option<DynValue>> {
        use DynValue::*;
        let name = self.0;
        let value = match name {
            "select" => {
                args.count(&[1])?;
                return Ok(args
                    .get(0)
                    .filter(|value| truthy(value))
                    .map(|_| input.clone()));
            }
            "not" => {
                args.count(&[0])?;
                Bool(!truthy(input))
            }
            "reverse" | "sort" | "unique" | "flatten" | "any" | "all" => {
                self.array_function(args, input)?
            }
            "length" => {
                args.count(&[0])?;
                let length = match input {
                    Null => 0,
                    String(text) => text.len(),
                    Seq(values) => values.len(),
                    Map(values) => values.len(),
                    _ => scalar_text(input).len(),
                };
                Int(length as i64)
            }
            "type" => {
                args.count(&[0])?;
                String(value_type(input).into())
            }
            "keys" => {
                args.count(&[0])?;
                Seq(match input {
                    Map(map) => sorted_entries(map)
                        .into_iter()
                        .map(|(key, _)| String(key.clone()))
                        .collect(),
                    Seq(array) => (0..array.len()).map(|index| Int(index as i64)).collect(),
                    _ => return Err(format!("keys cannot be used with {}", value_type(input))),
                })
            }
            "has" => {
                args.count(&[1])?;
                Bool(match input {
                    Map(map) => map.contains_key(args.string(0)?),
                    Seq(array) => args
                        .get(0)
                        .and_then(number)
                        .and_then(|(n, integer)| {
                            integer.then(|| index(n as i64, array.len())).flatten()
                        })
                        .is_some_and(|index| index < array.len()),
                    _ => false,
                })
            }
            "contains" => {
                args.count(&[1])?;
                Bool(contains_argument(input, args)?)
            }
            "sub" | "test" => self.regex_function(args, input)?,
            "split" => {
                args.count(&[1])?;
                if matches!(input, Null) {
                    return Ok(None);
                }
                Seq(split(string_input(input, name)?, args.string(0)?))
            }
            "join" => {
                args.count(&[1])?;
                let Seq(values) = input else {
                    return Err("join requires array input".to_owned());
                };
                let separator = args.string(0)?;
                let parts: Vec<_> = values
                    .iter()
                    .map(|value| match value {
                        Null | Seq(_) | Map(_) => std::string::String::new(),
                        value => scalar_text(value),
                    })
                    .collect();
                String(parts.join(separator))
            }
            "upcase" | "downcase" | "trim" => {
                args.count(&[0])?;
                let value = string_input(input, name)?;
                let formatted = match name {
                    "upcase" => value
                        .chars()
                        .map(|ch| {
                            let mut mapped = ch.to_uppercase();
                            let first = mapped.next().unwrap_or(ch);
                            if mapped.next().is_none() { first } else { ch }
                        })
                        .collect(),
                    "downcase" => value
                        .chars()
                        .map(|ch| ch.to_lowercase().next().unwrap_or(ch))
                        .collect(),
                    _ => value.trim().to_owned(),
                };
                String(formatted)
            }
            "tostring" => {
                args.count(&[0])?;
                match input {
                    String(_) => input.clone(),
                    _ => String(yaml_text(input)?),
                }
            }
            "tonumber" => {
                args.count(&[0])?;
                to_number(input)?
            }
            _ => return Err(format!("unsupported function {name:?}")),
        };
        Ok(Some(value))
    }

    fn array_function(self, args: &Arguments<'_>, input: &DynValue) -> Result<DynValue> {
        use DynValue::*;
        let name = self.0;
        args.count(if name == "flatten" { &[0, 1] } else { &[0] })?;
        let Seq(values) = input else {
            let suffix = if name == "sort" {
                " in override-expr"
            } else {
                ""
            };
            return Err(format!(
                "{name} only supports arrays{suffix}, got {}",
                value_type(input)
            ));
        };
        Ok(match name {
            "reverse" => Seq(values.iter().rev().cloned().collect()),
            "sort" => {
                let mut sorted = values.clone();
                let mut failure = None;
                sorted.sort_by(|left, right| {
                    sort_cmp(left, right).unwrap_or_else(|error| {
                        if failure.is_none() {
                            failure = Some(error);
                        }
                        std::cmp::Ordering::Equal
                    })
                });
                if let Some(error) = failure {
                    return Err(error);
                }
                Seq(sorted)
            }
            "unique" => {
                let mut seen = HashSet::new();
                let mut unique = Vec::new();
                for value in values {
                    // Collection keys retain the terminating newline emitted by Go's YAML serializer.
                    let mut key = as_text(value)?;
                    if !is_scalar(value) {
                        key.push('\n');
                    }
                    if seen.insert(key) {
                        unique.push(value.clone());
                    }
                }
                Seq(unique)
            }
            "flatten" => {
                let depth = if args.values.is_empty() {
                    usize::MAX
                } else {
                    let depth = args
                        .get(0)
                        .and_then(number)
                        .filter(|&(number, integer)| integer && number >= 0.0)
                        .ok_or("flatten depth must be a non-negative integer")?;
                    depth.0 as usize
                };
                let mut result = Vec::new();
                flatten(values, depth, &mut result);
                Seq(result)
            }
            "any" => Bool(values.iter().any(truthy)),
            "all" => Bool(values.iter().all(truthy)),
            _ => return Err(format!("unsupported function {name:?}")),
        })
    }

    fn regex_function(self, args: &Arguments<'_>, input: &DynValue) -> Result<DynValue> {
        let name = self.0;
        if name == "test" {
            args.count(&[1, 2])?;
            if args.values.len() == 2 {
                let options = args.string(1)?;
                if !options.trim_matches('g').is_empty() {
                    return Err(format!("unsupported test options {options:?}"));
                }
            }
        } else {
            args.count(&[2])?;
        }
        let value = string_input(input, name)?;
        let pattern = args.string(0)?;
        let regex = crate::go_regexp::compile(pattern)
            .map_err(|error| format!("invalid regular expression: {error}"))?;
        Ok(if name == "test" {
            DynValue::Bool(regex.is_match(value))
        } else {
            DynValue::String(regex.replace_all(value, args.string(1)?).into_owned())
        })
    }
}

struct Arguments<'a> {
    name: &'a str,
    values: Vec<Option<DynValue>>,
}

impl Arguments<'_> {
    fn count(&self, allowed: &[usize]) -> Result<()> {
        if allowed.contains(&self.values.len()) {
            return Ok(());
        }
        let counts = allowed
            .iter()
            .map(usize::to_string)
            .collect::<Vec<_>>()
            .join(" ");
        Err(format!(
            "{} expects [{counts}] arguments, got {}",
            self.name,
            self.values.len()
        ))
    }

    fn get(&self, index: usize) -> Option<&DynValue> {
        self.values.get(index).and_then(Option::as_ref)
    }

    fn string(&self, index: usize) -> Result<&str> {
        match self.get(index) {
            Some(DynValue::String(value)) => Ok(value),
            _ => Err(format!(
                "{} argument {} must be a string",
                self.name,
                index + 1
            )),
        }
    }
}

fn string_input<'a>(input: &'a DynValue, name: &str) -> Result<&'a str> {
    match input {
        DynValue::String(value) => Ok(value),
        _ => Err(format!("{name} requires string input")),
    }
}

fn to_number(input: &DynValue) -> Result<DynValue> {
    if number(input).is_some() {
        return Ok(input.clone());
    }
    let DynValue::String(text) = input else {
        return Err("tonumber requires string or number input".to_owned());
    };
    let invalid = || format!("cannot convert {text:?} to number");
    let (digits, base) =
        if let Some(digits) = text.strip_prefix("0x").or_else(|| text.strip_prefix("0X")) {
            (digits, 16)
        } else if let Some(digits) = text.strip_prefix("0o") {
            (digits, 8)
        } else if text.starts_with("0b") || text.starts_with("0B") {
            return Err(invalid());
        } else {
            (text.as_str(), 10)
        };
    if let Ok(value) = i64::from_str_radix(digits, base) {
        return Ok(DynValue::Int(value));
    }
    text.parse::<f64>()
        .map(DynValue::Float)
        .map_err(|_| invalid())
}

fn contains_argument(input: &DynValue, args: &Arguments<'_>) -> Result<bool> {
    use DynValue::*;
    if let String(text) = input {
        return Ok(text.contains(args.string(0)?));
    }
    let needle = args.get(0);
    let needle_type = needle.map_or("provider.overrideNoMatch", value_type);
    let matching_containers = matches!(
        (input, needle),
        (Seq(_), Some(Seq(_))) | (Map(_), Some(Map(_)))
    );
    if matching_containers {
        return Ok(needle.is_some_and(|needle| contains(input, needle)));
    }
    if !is_scalar(input) || needle.is_some_and(|needle| !is_scalar(needle)) {
        return Err(format!(
            "{needle_type} cannot check contained in {}",
            value_type(input)
        ));
    }
    Ok(needle.is_some_and(|needle| {
        value_type(needle) == value_type(input) && exact_equal(input, needle)
    }))
}

fn flatten(values: &[DynValue], depth: usize, out: &mut Vec<DynValue>) {
    for value in values {
        match value {
            DynValue::Seq(nested) if depth > 0 => flatten(nested, depth - 1, out),
            _ => out.push(value.clone()),
        }
    }
}

fn collection_values(input: &DynValue) -> Result<Vec<DynValue>> {
    match input {
        DynValue::Seq(array) => Ok(array.clone()),
        DynValue::Map(map) => Ok(sorted_entries(map)
            .into_iter()
            .map(|(_, value)| value.clone())
            .collect()),
        _ => Err(format!(
            "expected array or mapping, got {}",
            value_type(input)
        )),
    }
}

fn to_entries(input: &DynValue) -> Result<Vec<DynValue>> {
    let entry = |key, value: &DynValue| {
        DynValue::Map(Definition::from([
            ("key".to_owned(), key),
            ("value".to_owned(), value.clone()),
        ]))
    };
    Ok(match input {
        DynValue::Seq(array) => array
            .iter()
            .enumerate()
            .map(|(index, value)| entry(DynValue::Int(index as i64), value))
            .collect(),
        DynValue::Map(map) => sorted_entries(map)
            .into_iter()
            .map(|(key, value)| entry(DynValue::String(key.clone()), value))
            .collect(),
        _ => return Err(format!("{} has no keys", value_type(input))),
    })
}

fn from_entries(entries: &[DynValue]) -> Result<Definition> {
    let mut result = Definition::new();
    for (index, entry) in entries.iter().enumerate() {
        let DynValue::Map(fields) = entry else {
            return Err(format!("entry {index} must be a mapping"));
        };
        let key = fields
            .get("key")
            .ok_or_else(|| format!("entry {index} has no key"))?;
        let value = fields
            .get("value")
            .ok_or_else(|| format!("entry {index} has no value"))?;
        let DynValue::String(key) = key else {
            return Err(format!(
                "entry {index} key must be a string in override-expr"
            ));
        };
        result.insert(key.clone(), value.clone());
    }
    Ok(result)
}
