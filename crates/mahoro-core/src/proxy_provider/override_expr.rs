//! The provider's update-oriented yq expression language.

mod functions;
mod lexer;
mod parser;
mod path;
mod regexp;
mod value;
mod yaml_output;

#[cfg(test)]
mod tests;

use mahoro_common::structure::DynValue;

use super::Definition;
use functions::Function;
use path::Path;
use value::{Operator, apply_binary, as_text, truthy, value_type};

type Result<T> = std::result::Result<T, String>;

pub(super) struct OverrideExpr {
    source: String,
    statements: Vec<Statement>,
}

impl OverrideExpr {
    fn parse(source: String) -> Result<Self> {
        let statements = parser::parse(&source)?;
        Ok(Self { source, statements })
    }

    pub(super) fn parse_list(value: Option<&DynValue>) -> Result<Vec<Self>> {
        use DynValue::*;
        let items = match value {
            None | Some(Null) => return Ok(Vec::new()),
            Some(Seq(items)) => items,
            _ => return Err("'override.override-expr' is not a slice".to_owned()),
        };
        let mut compiled = Vec::new();
        for (index, item) in items.iter().enumerate() {
            let field = format!("override.override-expr[{index}]");
            let source = match item {
                Null => {
                    compiled.push(Self {
                        source: std::string::String::new(),
                        statements: Vec::new(),
                    });
                    continue;
                }
                String(source) => source.clone(),
                Int(value) => value.to_string(),
                Uint(value) => value.to_string(),
                Float(value) => format!("{value:E}"),
                other => {
                    let kind = match other {
                        Bool(_) => "bool",
                        Seq(_) => "[]interface {}",
                        _ => "map[string]interface {}",
                    };
                    return Err(format!(
                        "'{field}' expected type 'string', got unconvertible type '{kind}'"
                    ));
                }
            };
            compiled.push(Self::parse(source).map_err(|error| {
                format!("cannot parse '{field}' as provider.OverrideExpr: {error}")
            })?);
        }
        Ok(compiled)
    }

    pub(super) fn apply_all(expressions: &[Self], definition: &mut Definition) -> Result<()> {
        if expressions.is_empty() {
            return Ok(());
        }
        // Apply against a copy so a failed update cannot leak changes to the provider snapshot.
        let mut root = DynValue::Map(definition.clone());
        for (index, expression) in expressions.iter().enumerate() {
            for statement in &expression.statements {
                statement.apply(&mut root).map_err(|error| {
                    format!("override-expr[{index}] {:?}: {error}", expression.source)
                })?;
            }
        }
        let DynValue::Map(updated) = root else {
            unreachable!("statements preserve the root mapping")
        };
        *definition = updated;
        Ok(())
    }
}

enum Statement {
    Assign(Target, Operation, Expr),
    Delete(Vec<Path>),
    Filter(Expr),
}

enum Target {
    Path(Path),
    Conditional(Vec<TargetStage>),
}

enum TargetStage {
    Path(Path),
    Condition(Expr),
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Operation {
    Assign,
    Update,
    Compound(Operator),
}

enum Expr {
    Literal(DynValue),
    Path(Path),
    String(Vec<StringPart>),
    Array(Vec<Expr>),
    Map(Vec<(String, Expr)>),
    Update(Path, Operation, Box<Expr>),
    Pipeline(Vec<Expr>),
    Union(Vec<Expr>),
    Binary(Operator, Box<Expr>, Box<Expr>),
    Function(Function, Vec<Expr>),
}

enum StringPart {
    Text(String),
    Expr(Expr),
}

impl Statement {
    fn apply(&self, root: &mut DynValue) -> Result<()> {
        match self {
            Self::Assign(target, operation, expression) => {
                let update = Assignment::new(root, *operation, expression)?;
                if update.has_no_value() {
                    return Ok(());
                }
                match target {
                    Target::Path(path) => {
                        path.update(root, &|old| update.apply(old))
                            .map_err(|error| format!("update {path}: {error}"))?;
                        require_mapping(root, "root expression")
                    }
                    Target::Conditional(stages) => {
                        let selected = path::select_targets(root, stages)?;
                        for path in selected {
                            path.update(root, &|old| update.apply(old))
                                .map_err(|error| format!("update selected path: {error}"))?;
                            require_mapping(root, "root expression")?;
                        }
                        Ok(())
                    }
                }
            }
            Self::Delete(paths) => {
                path::delete(
                    root,
                    &paths
                        .iter()
                        .map(|path| path.0.as_slice())
                        .collect::<Vec<_>>(),
                );
                Ok(())
            }
            Self::Filter(expression) => {
                let result = expression
                    .single(root)?
                    .ok_or("filter expression produced no result; a mapping is required")?;
                require_mapping(&result, "filter expression")?;
                *root = result;
                Ok(())
            }
        }
    }
}

fn require_mapping(value: &DynValue, expression: &str) -> Result<()> {
    if matches!(value, DynValue::Map(_)) {
        Ok(())
    } else {
        Err(format!(
            "{expression} must produce a mapping, got {}",
            value_type(value)
        ))
    }
}

struct Assignment<'a> {
    operation: Operation,
    expression: &'a Expr,
    value: Option<DynValue>,
}

impl<'a> Assignment<'a> {
    fn new(root: &DynValue, operation: Operation, expression: &'a Expr) -> Result<Self> {
        let value = if operation == Operation::Update {
            None
        } else {
            expression.single(root)?
        };
        Ok(Self {
            operation,
            expression,
            value,
        })
    }

    fn has_no_value(&self) -> bool {
        self.operation != Operation::Update && self.value.is_none()
    }

    fn apply(&self, old: &DynValue) -> Result<DynValue> {
        match (self.operation, &self.value) {
            (Operation::Assign, Some(value)) => Ok(value.clone()),
            (Operation::Compound(operator), Some(value)) => apply_binary(operator, old, value),
            (Operation::Update, _) => {
                Ok(self.expression.single(old)?.unwrap_or_else(|| old.clone()))
            }
            _ => Ok(old.clone()),
        }
    }
}

impl Expr {
    fn single(&self, input: &DynValue) -> Result<Option<DynValue>> {
        let mut values = self.evaluate(input)?;
        match values.len() {
            0 | 1 => Ok(values.pop()),
            n => Err(format!(
                "expression produced {n} results; collect them with [...]"
            )),
        }
    }

    fn evaluate(&self, input: &DynValue) -> Result<Vec<DynValue>> {
        let value = match self {
            Self::Literal(value) => value.clone(),
            Self::Path(path) => return Ok(path.read(input)),
            Self::String(parts) => {
                let mut value = String::new();
                for part in parts {
                    match part {
                        StringPart::Text(text) => value.push_str(text),
                        StringPart::Expr(expr) => {
                            if let Some(first) = expr.evaluate(input)?.first() {
                                value.push_str(&as_text(first)?);
                            }
                        }
                    }
                }
                DynValue::String(value)
            }
            Self::Array(values) => DynValue::Seq(evaluate_list(values, input)?),
            Self::Map(entries) => {
                let mut map = Definition::new();
                for (key, expression) in entries {
                    if let Some(value) = expression.evaluate(input)?.pop() {
                        map.insert(key.clone(), value);
                    }
                }
                DynValue::Map(map)
            }
            Self::Update(path, operation, expression) => {
                let update = Assignment::new(input, *operation, expression)?;
                let mut root = input.clone();
                if !update.has_no_value() {
                    path.update(&mut root, &|old| update.apply(old))
                        .map_err(|error| format!("update {path}: {error}"))?;
                }
                root
            }
            Self::Pipeline(stages) => {
                let Some((first, rest)) = stages.split_first() else {
                    return Ok(Vec::new());
                };
                let mut values = first.evaluate(input)?;
                for stage in rest {
                    values = stage.evaluate_inputs(&values)?;
                }
                return Ok(values);
            }
            Self::Union(expressions) => return evaluate_list(expressions, input),
            Self::Binary(operator, left, right) => {
                return evaluate_binary(*operator, left, right, input);
            }
            Self::Function(function, args) => return function.evaluate(args, input),
        };
        Ok(vec![value])
    }

    fn evaluate_inputs(&self, inputs: &[DynValue]) -> Result<Vec<DynValue>> {
        let mut out = Vec::new();
        match self {
            // A union runs each branch over the complete stream before the next branch starts.
            Self::Union(branches) => {
                for branch in branches {
                    out.extend(branch.evaluate_inputs(inputs)?);
                }
            }
            _ => {
                for input in inputs {
                    out.extend(self.evaluate(input)?);
                }
            }
        }
        Ok(out)
    }
}

fn evaluate_list(expressions: &[Expr], input: &DynValue) -> Result<Vec<DynValue>> {
    let mut out = Vec::new();
    for expression in expressions {
        out.extend(expression.evaluate(input)?);
    }
    Ok(out)
}

fn evaluate_binary(
    op: Operator,
    left: &Expr,
    right: &Expr,
    input: &DynValue,
) -> Result<Vec<DynValue>> {
    let left = left.evaluate(input)?;
    if op == Operator::Alternative && left.is_empty() {
        return right.evaluate(input);
    }
    let short_result = |value: &DynValue| match op {
        Operator::Alternative if truthy(value) => Some(value.clone()),
        Operator::And if !truthy(value) => Some(DynValue::Bool(false)),
        Operator::Or if truthy(value) => Some(DynValue::Bool(true)),
        _ => None,
    };
    let right = if !matches!(op, Operator::And | Operator::Or | Operator::Alternative)
        || left.iter().any(|value| short_result(value).is_none())
    {
        right.evaluate(input)?
    } else {
        Vec::new()
    };
    let mut out = Vec::new();
    for value in &left {
        if let Some(result) = short_result(value) {
            out.push(result);
        } else {
            for other in &right {
                out.push(apply_binary(op, value, other)?);
            }
        }
    }
    Ok(out)
}
