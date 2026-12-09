use std::cmp::Ordering;

use mahoro_common::structure::DynValue;

use super::{Definition, Result};

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Operator {
    Or,
    And,
    Alternative,
    Equal,
    NotEqual,
    Less,
    LessEqual,
    Greater,
    GreaterEqual,
    Add,
    Subtract,
    Multiply,
    Divide,
    Modulo,
}

impl Operator {
    pub(super) fn precedence(self) -> u8 {
        use Operator::*;
        match self {
            Or => 1,
            And => 2,
            Alternative => 3,
            Equal | NotEqual | Less | LessEqual | Greater | GreaterEqual => 4,
            Add | Subtract => 5,
            Multiply | Divide | Modulo => 6,
        }
    }

    fn name(self) -> &'static str {
        use Operator::*;
        match self {
            Or => "or",
            And => "and",
            Alternative => "//",
            Equal => "==",
            NotEqual => "!=",
            Less => "<",
            LessEqual => "<=",
            Greater => ">",
            GreaterEqual => ">=",
            Add => "+",
            Subtract => "-",
            Multiply => "*",
            Divide => "/",
            Modulo => "%",
        }
    }
}

pub(super) fn apply_binary(op: Operator, left: &DynValue, right: &DynValue) -> Result<DynValue> {
    use DynValue::*;
    use Operator::*;
    Ok(match (op, left, right) {
        (And, _, _) => Bool(truthy(left) && truthy(right)),
        (Or, _, _) => Bool(truthy(left) || truthy(right)),
        (Alternative, _, _) => right.clone(),
        (Equal | NotEqual, _, _) => Bool(yq_equal(left, right) == (op == Equal)),
        (Less | LessEqual | Greater | GreaterEqual, _, _) => Bool(ordered(op, left, right)?),
        (Add | Subtract, Null, _) => right.clone(),
        (Add, String(_), Null) => left.clone(),
        (Add, String(value), _) if is_scalar(right) => {
            String(format!("{value}{}", scalar_text(right)))
        }
        (Add, String(_), _) => return Err(format!("cannot add string and {}", value_type(right))),
        (Add, Seq(_), Null) => left.clone(),
        (Add, Seq(a), Seq(b)) => Seq(a.iter().chain(b).cloned().collect()),
        (Add, Seq(a), _) => Seq(a.iter().chain(std::iter::once(right)).cloned().collect()),
        (Add, Map(a), Map(b)) => Map(a
            .iter()
            .chain(b)
            .map(|(key, value)| (key.clone(), value.clone()))
            .collect()),
        (Add, Map(_), _) => return Err(format!("cannot add mapping and {}", value_type(right))),
        (Add, _, String(value)) if is_scalar(left) => {
            String(format!("{}{value}", scalar_text(left)))
        }
        (Subtract, Seq(a), Seq(b)) => Seq(a
            .iter()
            .filter(|item| !b.iter().any(|other| exact_equal(item, other)))
            .cloned()
            .collect()),
        (Subtract, Seq(_), _) => {
            return Err(format!(
                "{} cannot be subtracted from !!seq",
                value_type(right)
            ));
        }
        (Multiply, _, Null) => left.clone(),
        (Multiply, Null, Seq(_) | Map(_)) | (Multiply, Seq(_), Seq(_)) => right.clone(),
        (Multiply, Map(a), Map(b)) => Map(merge(a, b)),
        (Multiply, Map(_), _) => {
            return Err(format!("cannot multiply mapping and {}", value_type(right)));
        }
        (Multiply, String(value), _) => String(repeat(value, right)?),
        (Multiply, _, String(value)) => String(repeat(value, left)?),
        (Divide, String(value), String(separator)) => Seq(if value.is_empty() {
            Vec::new()
        } else {
            split(value, separator)
        }),
        _ => return apply_numbers(op, left, right),
    })
}

fn merge(left: &Definition, right: &Definition) -> Definition {
    let mut merged = left.clone();
    for (key, value) in right {
        let new = match (merged.get(key), value) {
            (Some(DynValue::Map(left)), DynValue::Map(right)) => DynValue::Map(merge(left, right)),
            _ => value.clone(),
        };
        merged.insert(key.clone(), new);
    }
    merged
}

fn repeat(value: &str, count: &DynValue) -> Result<String> {
    let Some((count, true)) = number(count) else {
        return Err("string multiplier must be a non-negative integer".to_owned());
    };
    if count < 0.0 {
        return Err("string multiplier must be a non-negative integer".to_owned());
    }
    if count > 10_000_000.0 {
        return Err("string multiplier cannot exceed 10 million".to_owned());
    }
    Ok(value.repeat(count as usize))
}

fn apply_numbers(op: Operator, left: &DynValue, right: &DynValue) -> Result<DynValue> {
    use Operator::*;

    let (Some((a, a_integer)), Some((b, b_integer))) = (number(left), number(right)) else {
        return Err(format!(
            "operator {} cannot be used with {} and {}",
            op.name(),
            value_type(left),
            value_type(right)
        ));
    };
    // The reference promotes all numbers to float64 before its signed integer operations.
    let as_go_int = |value| {
        if value >= i64::MAX as f64 {
            i64::MIN
        } else {
            value as i64
        }
    };
    let result = match op {
        Add | Subtract | Multiply if a_integer && b_integer => {
            let (a, b) = (as_go_int(a), as_go_int(b));
            let number = match op {
                Add => a.wrapping_add(b),
                Subtract => a.wrapping_sub(b),
                _ => a.wrapping_mul(b),
            };
            DynValue::Int(number)
        }
        Modulo if a_integer && b_integer => {
            if b == 0.0 {
                return Err("cannot modulo by zero".to_owned());
            }
            DynValue::Int(as_go_int(a).wrapping_rem(as_go_int(b)))
        }
        Add => DynValue::Float(a + b),
        Subtract => DynValue::Float(a - b),
        Multiply => DynValue::Float(a * b),
        Divide => DynValue::Float(a / b),
        Modulo => DynValue::Float(a % b),
        _ => return Err(format!("unsupported numeric operator {:?}", op.name())),
    };
    Ok(result)
}

fn ordered(op: Operator, left: &DynValue, right: &DynValue) -> Result<bool> {
    use DynValue::Null;
    use Operator::*;

    if !is_scalar(left) || !is_scalar(right) {
        return Err(format!(
            "cannot compare {} and {}",
            value_type(left),
            value_type(right)
        ));
    }
    if matches!(left, Null) || matches!(right, Null) {
        return Ok(matches!((left, right), (Null, Null)) && matches!(op, LessEqual | GreaterEqual));
    }
    let cmp = compare(left, right)?;
    Ok(match op {
        Less => cmp.is_lt(),
        LessEqual => cmp.is_le(),
        Greater => cmp.is_gt(),
        _ => cmp.is_ge(),
    })
}

fn compare(left: &DynValue, right: &DynValue) -> Result<Ordering> {
    if let Some((a, _)) = number(left) {
        let (b, _) = number(right)
            .ok_or_else(|| format!("cannot compare number and {}", value_type(right)))?;
        Ok(a.partial_cmp(&b).unwrap_or(Ordering::Equal))
    } else if let (DynValue::String(a), DynValue::String(b)) = (left, right) {
        Ok(a.cmp(b))
    } else {
        Err(format!(
            "cannot compare {} and {}",
            value_type(left),
            value_type(right)
        ))
    }
}

pub(super) fn sort_cmp(left: &DynValue, right: &DynValue) -> Result<Ordering> {
    let rank = |value: &DynValue| match value {
        DynValue::Null => 0,
        DynValue::Bool(_) => 1,
        DynValue::Int(_) | DynValue::Uint(_) | DynValue::Float(_) => 2,
        DynValue::String(_) => 3,
        _ => 4,
    };
    let a = rank(left);
    let b = rank(right);
    if a != b {
        return Ok(a.cmp(&b));
    }
    match (left, right) {
        (DynValue::Null, DynValue::Null) => Ok(Ordering::Equal),
        (DynValue::Bool(a), DynValue::Bool(b)) => Ok(a.cmp(b)),
        _ if a != 4 => compare(left, right),
        _ => Err("sort only supports scalar array values in override-expr".to_owned()),
    }
}

fn yq_equal(left: &DynValue, right: &DynValue) -> bool {
    if !is_scalar(left) || !is_scalar(right) {
        return false;
    }
    match (left, right) {
        (DynValue::Null, DynValue::Null) => true,
        (DynValue::Null, _) | (_, DynValue::Null) => false,
        _ => match (number(left), number(right)) {
            (Some(a), Some(b)) => a == b,
            _ => scalar_text(left) == scalar_text(right),
        },
    }
}

pub(super) fn exact_equal(left: &DynValue, right: &DynValue) -> bool {
    match (number(left), number(right)) {
        (Some(a), Some(b)) => a == b,
        _ => left == right,
    }
}

pub(super) fn contains(container: &DynValue, contained: &DynValue) -> bool {
    let matches_value =
        |candidate, wanted| exact_equal(candidate, wanted) || contains(candidate, wanted);
    match (container, contained) {
        (DynValue::String(haystack), DynValue::String(needle)) => haystack.contains(needle),
        (DynValue::Seq(values), DynValue::Seq(wanted)) => wanted
            .iter()
            .all(|item| values.iter().any(|value| matches_value(value, item))),
        (DynValue::Seq(values), _) => values.iter().any(|value| matches_value(value, contained)),
        (DynValue::Map(values), DynValue::Map(wanted)) => wanted.iter().all(|(key, item)| {
            values
                .get(key)
                .is_some_and(|value| matches_value(value, item))
        }),
        _ => false,
    }
}

pub(super) fn truthy(value: &DynValue) -> bool {
    !matches!(value, DynValue::Null | DynValue::Bool(false))
}

pub(super) fn value_type(value: &DynValue) -> &'static str {
    match value {
        DynValue::Null => "!!null",
        DynValue::Bool(_) => "!!bool",
        DynValue::String(_) | DynValue::ByteString(_) => "!!str",
        DynValue::Seq(_) => "!!seq",
        DynValue::Map(_) => "!!map",
        DynValue::Int(_) | DynValue::Uint(_) => "!!int",
        DynValue::Float(_) => "!!float",
    }
}

pub(super) fn number(value: &DynValue) -> Option<(f64, bool)> {
    match value {
        DynValue::Int(value) => Some((*value as f64, true)),
        DynValue::Uint(value) => Some((*value as f64, true)),
        DynValue::Float(value) => Some((*value, false)),
        _ => None,
    }
}

pub(super) fn split(input: &str, separator: &str) -> Vec<DynValue> {
    if separator.is_empty() {
        input
            .chars()
            .map(|ch| DynValue::String(ch.to_string()))
            .collect()
    } else {
        input
            .split(separator)
            .map(|part| DynValue::String(part.to_owned()))
            .collect()
    }
}

pub(super) fn is_scalar(value: &DynValue) -> bool {
    !matches!(value, DynValue::Seq(_) | DynValue::Map(_))
}

pub(super) fn scalar_text(value: &DynValue) -> String {
    match value {
        DynValue::Null => "null".to_owned(),
        DynValue::Bool(value) => value.to_string(),
        DynValue::Int(value) => value.to_string(),
        DynValue::Uint(value) => value.to_string(),
        DynValue::Float(value) => float_text(*value),
        DynValue::String(value) => value.clone(),
        DynValue::ByteString(value) => String::from_utf8_lossy(value).into_owned(),
        _ => String::new(),
    }
}

fn float_text(value: f64) -> String {
    if value.is_infinite() {
        return if value.is_sign_negative() {
            "-Inf"
        } else {
            "+Inf"
        }
        .into();
    }
    let magnitude = value.abs();
    if magnitude != 0.0 && !(0.0001..1_000_000.0).contains(&magnitude) && value.is_finite() {
        let rendered = format!("{value:e}");
        if let Some((digits, exponent)) = rendered.split_once('e')
            && let Ok(exponent) = exponent.parse::<i32>()
        {
            return format!("{digits}e{exponent:+03}");
        }
    }
    value.to_string()
}

/// Interpolation and uniqueness stringify scalars directly and use YAML for collections.
pub(super) fn as_text(value: &DynValue) -> Result<String> {
    if is_scalar(value) {
        Ok(scalar_text(value))
    } else {
        yaml_text(value)
    }
}

pub(super) fn yaml_text(value: &DynValue) -> Result<String> {
    super::yaml_output::render(value)
}
