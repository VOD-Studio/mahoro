use serde::Deserialize;
use serde_json::{Value, json};

use super::{Definition, DynValue, OverrideExpr};

#[derive(Deserialize)]
struct Case {
    expressions: Vec<String>,
    input: Option<Definition>,
    output: Option<Value>,
    parse_error: Option<String>,
    eval_error: Option<String>,
}

fn recorded_value(value: DynValue) -> Value {
    match value {
        DynValue::Float(number) if !number.is_finite() => {
            let text = if number.is_nan() {
                "NaN"
            } else if number.is_sign_negative() {
                "-Inf"
            } else {
                "+Inf"
            };
            json!({"$float": text})
        }
        DynValue::Seq(values) => Value::Array(values.into_iter().map(recorded_value).collect()),
        DynValue::Map(values) => Value::Object(
            values
                .into_iter()
                .map(|(key, value)| (key, recorded_value(value)))
                .collect(),
        ),
        other => serde_json::to_value(other).unwrap(),
    }
}

fn verify_case(case: &Case) -> Result<(), String> {
    let mut mapping = case.input.clone().unwrap_or_default();
    let mut expressions = Vec::new();
    for expression in &case.expressions {
        let program = OverrideExpr::parse(expression.clone());
        if let Some(expected) = &case.parse_error {
            return match program {
                Err(error) if &error == expected => Ok(()),
                Err(error) => Err(format!("parse error {error:?}, expected {expected:?}")),
                Ok(_) => Err(format!("parsed successfully, expected {expected:?}")),
            };
        }
        expressions.push(program?);
    }
    if let Err(error) = OverrideExpr::apply_all(&expressions, &mut mapping) {
        return if case.eval_error.as_deref() == Some(&error) {
            Ok(())
        } else {
            Err(error)
        };
    }
    let actual = recorded_value(DynValue::Map(mapping));
    match &case.output {
        Some(expected) if expected == &actual => Ok(()),
        Some(expected) => Err(format!("got {actual}, expected {expected}")),
        None => Err(format!(
            "evaluated successfully, expected {:?}",
            case.eval_error
        )),
    }
}

#[test]
fn matches_recorded_mihomo_overrides() {
    let mut failures = Vec::new();
    let cases = include_str!("../../../../../rust/app-cases/override-expr.jsonl");
    for (index, line) in cases.lines().enumerate() {
        let case: Case = serde_json::from_str(line).unwrap_or_else(|error| {
            panic!("invalid override fixture on line {}: {error}", index + 1)
        });
        if let Err(error) = verify_case(&case) {
            failures.push(format!(
                "case {} {:?}: {error}",
                index + 1,
                case.expressions
            ));
        }
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}
