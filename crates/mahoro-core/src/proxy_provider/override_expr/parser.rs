use mahoro_common::structure::DynValue;

use super::lexer::{Kind, Token, decode_string, string_end, tokenize};
use super::path::{Path, Segment};
use super::{Expr, Function, Operator, Result, Statement, StringPart, Target, TargetStage};

pub(super) fn parse(source: &str) -> Result<Vec<Statement>> {
    Parser {
        tokens: tokenize(source)?,
        pos: 0,
    }
    .statements()
}

struct Parser<'a> {
    tokens: Vec<Token<'a>>,
    pos: usize,
}

impl<'a> Parser<'a> {
    fn peek(&self) -> Token<'a> {
        self.tokens[self.pos]
    }

    fn next(&mut self) -> Token<'a> {
        let token = self.peek();
        if token.kind != Kind::End {
            self.pos += 1;
        }
        token
    }

    fn consume(&mut self, kind: Kind) -> bool {
        if self.peek().kind == kind {
            self.next();
            true
        } else {
            false
        }
    }

    fn expect(&mut self, kind: Kind, message: &str) -> Result<Token<'a>> {
        let token = self.next();
        if token.kind != kind {
            return Err(token.error(message));
        }
        Ok(token)
    }

    fn end(&self) -> Result<()> {
        let token = self.peek();
        if token.kind != Kind::End {
            return Err(token.error(format!("unexpected {:?}", token.text)));
        }
        Ok(())
    }

    fn identifier(&self, name: &str) -> bool {
        self.peek().kind == Kind::Ident && self.peek().text == name
    }

    fn statements(&mut self) -> Result<Vec<Statement>> {
        if self.peek().kind == Kind::End {
            return Err("expression is empty".to_owned());
        }
        let mut statements = Vec::new();
        loop {
            statements.push(self.statement()?);
            if !self.consume(Kind::Pipe) {
                break;
            }
            if self.peek().kind == Kind::End {
                return Err(self.peek().error("expected expression after pipe"));
            }
        }
        self.end()?;
        Ok(statements)
    }

    fn statement(&mut self) -> Result<Statement> {
        if self.identifier("del") {
            self.next();
            self.expect(Kind::OpenParen, "expected '(' after del")?;
            let mut paths = Vec::new();
            loop {
                paths.push(self.path()?);
                if !self.consume(Kind::Comma) {
                    break;
                }
            }
            self.expect(Kind::CloseParen, "expected ')' after del arguments")?;
            if paths.iter().any(|path| path.0.is_empty()) {
                return Err(self
                    .peek()
                    .error("del(.) cannot be represented by a mapping override"));
            }
            return Ok(Statement::Delete(paths));
        }
        if !self.starts_assignment() {
            return Ok(Statement::Filter(self.union()?));
        }
        let target = if self.peek().kind == Kind::OpenParen {
            self.target()?
        } else {
            Target::Path(self.path()?)
        };
        let token = self.next();
        let Kind::Assign(operation) = token.kind else {
            return Err(token.error("expected assignment operator after path"));
        };
        Ok(Statement::Assign(
            target,
            operation,
            self.expression(false)?,
        ))
    }

    fn starts_assignment(&mut self) -> bool {
        if self.peek().kind == Kind::Dot {
            let position = self.pos;
            let is_assignment = self.path().is_ok() && matches!(self.peek().kind, Kind::Assign(_));
            self.pos = position;
            return is_assignment;
        }
        if self.peek().kind == Kind::OpenParen {
            let mut depth = 0usize;
            for (position, token) in self.tokens.iter().enumerate().skip(self.pos) {
                match token.kind {
                    Kind::OpenParen => depth += 1,
                    Kind::CloseParen => {
                        depth -= 1;
                        if depth == 0 {
                            return self
                                .tokens
                                .get(position + 1)
                                .is_some_and(|token| matches!(token.kind, Kind::Assign(_)));
                        }
                    }
                    _ => {}
                }
            }
        }
        false
    }

    fn target(&mut self) -> Result<Target> {
        self.expect(Kind::OpenParen, "expected '('")?;
        let mut stages = Vec::new();
        loop {
            let item = if self.identifier("select") {
                self.next();
                self.expect(Kind::OpenParen, "expected '(' after select")?;
                let condition = self.expression(true)?;
                self.expect(Kind::CloseParen, "expected ')' after select condition")?;
                TargetStage::Condition(condition)
            } else {
                TargetStage::Path(self.path()?)
            };
            stages.push(item);
            if !self.consume(Kind::Pipe) {
                break;
            }
        }
        self.expect(Kind::CloseParen, "expected ')' after assignment path")?;
        if !stages
            .iter()
            .any(|stage| matches!(stage, TargetStage::Path(_)))
        {
            return Err(self
                .peek()
                .error("conditional assignment must select a path"));
        }
        Ok(Target::Conditional(stages))
    }

    fn path(&mut self) -> Result<Path> {
        self.expect(Kind::Dot, "expected path starting with '.'")?;
        let mut path = Vec::new();
        if matches!(self.peek().kind, Kind::Ident | Kind::String) {
            path.push(Self::field(self.next())?);
        }
        loop {
            let segment = match self.peek().kind {
                Kind::Dot => {
                    self.next();
                    let token = self.next();
                    if !matches!(token.kind, Kind::Ident | Kind::String) {
                        return Err(token.error("expected field name after '.'"));
                    }
                    Self::field(token)?
                }
                Kind::OpenArray => {
                    self.next();
                    if self.consume(Kind::CloseArray) {
                        path.push(Segment::Wildcard);
                        continue;
                    }
                    let token = self.next();
                    let segment = match token.kind {
                        Kind::Ident | Kind::String => Self::field(token)?,
                        Kind::Number | Kind::Binary(Operator::Subtract) => {
                            let text = if token.kind == Kind::Number {
                                token.text.to_owned()
                            } else {
                                let number =
                                    self.expect(Kind::Number, "expected array index after '-'")?;
                                format!("-{}", number.text)
                            };
                            let index = text.parse::<i64>().map_err(|_| {
                                token.error(format!("invalid array index {text:?}"))
                            })?;
                            Segment::Index(index)
                        }
                        _ => return Err(token.error("expected field name or array index")),
                    };
                    self.expect(Kind::CloseArray, "expected ']' after path index")?;
                    segment
                }
                _ => return Ok(Path(path)),
            };
            path.push(segment);
        }
    }

    fn field(token: Token<'_>) -> Result<Segment> {
        let key = if token.kind == Kind::String {
            decode_string(token.text, token.start + 1).map_err(|error| token.error(error))?
        } else {
            token.text.to_owned()
        };
        Ok(Segment::Field(key))
    }

    fn union(&mut self) -> Result<Expr> {
        let first = self.expression(true)?;
        if !self.consume(Kind::Comma) {
            return Ok(first);
        }
        let mut items = vec![first];
        loop {
            items.push(self.expression(true)?);
            if !self.consume(Kind::Comma) {
                return Ok(Expr::Union(items));
            }
        }
    }

    fn expression(&mut self, allow_pipeline: bool) -> Result<Expr> {
        let first = self.stage(allow_pipeline)?;
        if !allow_pipeline || !self.consume(Kind::Pipe) {
            return Ok(first);
        }
        let mut stages = vec![first];
        loop {
            stages.push(self.stage(true)?);
            if !self.consume(Kind::Pipe) {
                return Ok(Expr::Pipeline(stages));
            }
        }
    }

    fn stage(&mut self, allow_boolean: bool) -> Result<Expr> {
        if self.peek().kind == Kind::Dot {
            let position = self.pos;
            if let Ok(path) = self.path()
                && let Kind::Assign(operation) = self.peek().kind
            {
                self.next();
                return Ok(Expr::Update(
                    path,
                    operation,
                    Box::new(self.expression(false)?),
                ));
            }
            self.pos = position;
        }
        self.binary(if allow_boolean { 1 } else { 3 })
    }

    fn binary(&mut self, minimum: u8) -> Result<Expr> {
        let mut left = self.primary()?;
        loop {
            let operator = match self.peek().kind {
                Kind::Binary(operator) => operator,
                Kind::Ident if self.identifier("and") => Operator::And,
                Kind::Ident if self.identifier("or") => Operator::Or,
                _ => break,
            };
            let precedence = operator.precedence();
            if precedence < minimum {
                break;
            }
            self.next();
            let right = self.binary(precedence + 1)?;
            left = Expr::Binary(operator, Box::new(left), Box::new(right));
        }
        Ok(left)
    }

    fn primary(&mut self) -> Result<Expr> {
        let token = self.next();
        match token.kind {
            Kind::Dot => {
                self.pos -= 1;
                Ok(Expr::Path(self.path()?))
            }
            Kind::String => Self::parse_string(token),
            Kind::Number => Self::number(token, token.text),
            Kind::Binary(Operator::Subtract) => {
                let number = self.next();
                if number.kind != Kind::Number {
                    return Err(token.error("unary '-' is only supported for number literals"));
                }
                Self::number(number, &format!("-{}", number.text))
            }
            Kind::OpenParen => {
                let expression = self.union()?;
                self.expect(Kind::CloseParen, "expected ')'")?;
                Ok(expression)
            }
            Kind::OpenArray => Ok(Expr::Array(self.items(
                Kind::CloseArray,
                "expected ']' after array",
                false,
            )?)),
            Kind::OpenMap => self.map(),
            Kind::Ident => self.named(token),
            _ => Err(token.error("expected value")),
        }
    }

    fn items(&mut self, close: Kind, error: &str, semicolon: bool) -> Result<Vec<Expr>> {
        let mut items = Vec::new();
        if self.consume(close) {
            return Ok(items);
        }
        loop {
            items.push(self.expression(true)?);
            if !self.consume(Kind::Comma) && !(semicolon && self.consume(Kind::Semicolon)) {
                break;
            }
        }
        self.expect(close, error)?;
        Ok(items)
    }

    fn map(&mut self) -> Result<Expr> {
        let mut entries = Vec::new();
        if self.consume(Kind::CloseMap) {
            return Ok(Expr::Map(entries));
        }
        loop {
            let key = self.expect(Kind::String, "expected quoted map key")?;
            self.expect(Kind::Colon, "expected ':' after map key")?;
            entries.push((
                decode_string(key.text, key.start + 1)?,
                self.expression(true)?,
            ));
            if !self.consume(Kind::Comma) {
                break;
            }
        }
        self.expect(Kind::CloseMap, "expected '}' after map")?;
        Ok(Expr::Map(entries))
    }

    fn named(&mut self, token: Token<'_>) -> Result<Expr> {
        let value = match token.text {
            "true" => DynValue::Bool(true),
            "false" => DynValue::Bool(false),
            "null" | "~" => DynValue::Null,
            name => {
                let args = if self.consume(Kind::OpenParen) {
                    self.items(
                        Kind::CloseParen,
                        "expected ')' after function arguments",
                        true,
                    )?
                } else {
                    Vec::new()
                };
                let function = Function::parse(name)
                    .ok_or_else(|| token.error(format!("unknown function {name:?}")))?;
                return Ok(Expr::Function(function, args));
            }
        };
        Ok(Expr::Literal(value))
    }

    fn number(token: Token<'_>, source: &str) -> Result<Expr> {
        let invalid = || token.error(format!("invalid number {source:?}"));
        // The reference chooses the floating parser before checking the hexadecimal prefix.
        let value = if source.contains(['.', 'e', 'E']) {
            let float: f64 = source.parse().map_err(|_| invalid())?;
            if !float.is_finite() {
                return Err(invalid());
            }
            DynValue::Float(float)
        } else if let Some(hex) = source
            .strip_prefix("0x")
            .or_else(|| source.strip_prefix("0X"))
        {
            DynValue::Int(i64::from_str_radix(hex, 16).map_err(|_| invalid())?)
        } else {
            DynValue::Int(source.parse().map_err(|_| invalid())?)
        };
        Ok(Expr::Literal(value))
    }

    fn parse_string(token: Token<'_>) -> Result<Expr> {
        let raw = token.text;
        let mut parts = Vec::new();
        let mut literal = 0;
        let mut position = 0;
        let bytes = raw.as_bytes();
        while position + 1 < bytes.len() {
            if bytes[position] != b'\\' {
                position += 1;
                continue;
            }
            if bytes[position + 1] != b'(' {
                position += 2;
                continue;
            }
            let text = decode_string(&raw[literal..position], token.start + 1 + literal)?;
            if !text.is_empty() {
                parts.push(StringPart::Text(text));
            }
            let start = position + 2;
            let end = interpolation_end(bytes, start)
                .ok_or_else(|| token.error("unterminated interpolation"))?;
            let source = raw[start..end].replace("\\\"", "\"");
            let parse = || {
                let mut parser = Parser {
                    tokens: tokenize(&source)?,
                    pos: 0,
                };
                let expression = parser.union()?;
                parser.end()?;
                Ok::<_, String>(expression)
            };
            parts.push(StringPart::Expr(parse().map_err(|error| {
                token.error(format!("invalid interpolation: {error}"))
            })?));
            position = end + 1;
            literal = position;
        }
        let text = decode_string(&raw[literal..], token.start + 1 + literal)?;
        if parts.is_empty() {
            return Ok(Expr::Literal(DynValue::String(text)));
        }
        if !text.is_empty() {
            parts.push(StringPart::Text(text));
        }
        Ok(Expr::String(parts))
    }
}

fn interpolation_end(bytes: &[u8], mut position: usize) -> Option<usize> {
    let mut depth = 0usize;
    while let Some(byte) = bytes.get(position) {
        match byte {
            b'\\' => position += 1,
            b'"' => position = string_end(bytes, position + 1)?,
            b'(' => depth += 1,
            b')' if depth == 0 => return Some(position),
            b')' => depth -= 1,
            _ => {}
        }
        position += 1;
    }
    None
}
