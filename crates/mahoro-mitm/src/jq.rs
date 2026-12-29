//! Bounded pure-Rust `jq` expression compiler and evaluator for MITM JSON body
//! rewrites (`http-response-jq` / `http-request-jq` in Surge & Shadowrocket modules).
//!
//! Designed for untrusted third-party modules: enforces strict parse depth,
//! evaluation recursion depth, step budget, and output cardinality limits so a
//! malformed or adversarial filter can never stall an HTTP worker.

use std::collections::HashMap;
use std::fmt;
use std::sync::Arc;

use serde_json::{Map, Number, Value};

use crate::MitmError;
use crate::rewrite::CompiledRegex;

const MAX_PARSE_DEPTH: usize = 64;
const MAX_EVAL_DEPTH: usize = 64;
const MAX_EVAL_STEPS: usize = 200_000;
const MAX_STREAM_OUTPUTS: usize = 16_384;
const MAX_STRING_REPEAT: usize = 1_024 * 1_024;

/// Compiled, immutable `jq` program ready to evaluate against JSON HTTP bodies.
#[derive(Clone)]
pub struct CompiledJq {
    source: String,
    expr: Arc<Expr>,
}

impl fmt::Debug for CompiledJq {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CompiledJq")
            .field("source", &self.source)
            .finish()
    }
}

impl CompiledJq {
    /// Parses and validates a `jq` filter expression.
    pub fn compile(source: &str) -> Result<Self, MitmError> {
        let trimmed = source.trim();
        if trimmed.is_empty() {
            return Err(MitmError::InvalidConfig(
                "jq expression must not be empty".to_owned(),
            ));
        }
        let tokens = tokenize(trimmed)
            .map_err(|e| MitmError::InvalidConfig(format!("invalid jq expression: {e}")))?;
        let mut parser = Parser::new(&tokens);
        let expr = parser
            .parse_program()
            .map_err(|e| MitmError::InvalidConfig(format!("invalid jq expression: {e}")))?;
        Ok(Self {
            source: trimmed.to_owned(),
            expr: Arc::new(expr),
        })
    }

    /// Returns the original trimmed `jq` expression string.
    #[must_use]
    pub fn source(&self) -> &str {
        &self.source
    }

    /// Evaluates the compiled filter against `input` and returns the first output value.
    pub fn eval_value(&self, input: Value) -> Result<Option<Value>, String> {
        let mut budget = EvalBudget::new();
        let env = Env::default();
        let outputs = eval(&self.expr, &input, &env, &mut budget)?;
        Ok(outputs.into_iter().next())
    }

    /// Parses `body` as JSON, runs the filter, and returns `Some(serialized)` if the
    /// JSON value changed (or `None` when the body is not JSON, unchanged, or errors).
    #[must_use]
    pub fn rewrite_json_body(&self, body: &str) -> Option<String> {
        let parsed: Value = serde_json::from_str(body).ok()?;
        let updated = self.eval_value(parsed.clone()).ok()??;
        if updated == parsed {
            return None;
        }
        serde_json::to_string(&updated).ok()
    }
}

// ---------------------------------------------------------------------------
// Lexer
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, PartialEq)]
enum Token {
    Dot,
    DotDot,
    Pipe,
    Comma,
    Semicolon,
    Colon,
    Question,
    Alt,      // //
    Assign,   // =
    Update,   // |=
    AddEq,    // +=
    SubEq,    // -=
    MulEq,    // *=
    DivEq,    // /=
    ModEq,    // %=
    AltEq,    // //=
    Eq,       // ==
    Ne,       // !=
    Lt,       // <
    Le,       // <=
    Gt,       // >
    Ge,       // >=
    Plus,     // +
    Minus,    // -
    Star,     // *
    Slash,    // /
    Percent,  // %
    LParen,   // (
    RParen,   // )
    LBracket, // [
    RBracket, // ]
    LBrace,   // {
    RBrace,   // }
    Ident(String),
    Field(String),
    Var(String),
    Str(String),
    Num(Number),
    Eof,
}

fn tokenize(input: &str) -> Result<Vec<Token>, String> {
    let bytes = input.as_bytes();
    let mut i = 0usize;
    let mut out = Vec::new();

    while i < bytes.len() {
        let b = bytes[i];
        if b.is_ascii_whitespace() {
            i += 1;
            continue;
        }
        if b == b'#' {
            while i < bytes.len() && bytes[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        match b {
            b'.' => {
                if bytes.get(i + 1) == Some(&b'.') {
                    out.push(Token::DotDot);
                    i += 2;
                } else if bytes.get(i + 1).is_some_and(u8::is_ascii_digit) {
                    let (num, next) = lex_number(input, i)?;
                    out.push(Token::Num(num));
                    i = next;
                } else if bytes.get(i + 1) == Some(&b'"') {
                    let (s, next) = lex_string(input, i + 1)?;
                    out.push(Token::Field(s));
                    i = next;
                } else if bytes
                    .get(i + 1)
                    .is_some_and(|c| c.is_ascii_alphabetic() || *c == b'_')
                {
                    let start = i + 1;
                    let mut end = start;
                    while end < bytes.len()
                        && (bytes[end].is_ascii_alphanumeric() || bytes[end] == b'_')
                    {
                        end += 1;
                    }
                    out.push(Token::Field(input[start..end].to_owned()));
                    i = end;
                } else {
                    out.push(Token::Dot);
                    i += 1;
                }
            }
            b'|' => {
                if bytes.get(i + 1) == Some(&b'=') {
                    out.push(Token::Update);
                    i += 2;
                } else {
                    out.push(Token::Pipe);
                    i += 1;
                }
            }
            b',' => {
                out.push(Token::Comma);
                i += 1;
            }
            b';' => {
                out.push(Token::Semicolon);
                i += 1;
            }
            b':' => {
                out.push(Token::Colon);
                i += 1;
            }
            b'?' => {
                out.push(Token::Question);
                i += 1;
            }
            b'(' => {
                out.push(Token::LParen);
                i += 1;
            }
            b')' => {
                out.push(Token::RParen);
                i += 1;
            }
            b'[' => {
                out.push(Token::LBracket);
                i += 1;
            }
            b']' => {
                out.push(Token::RBracket);
                i += 1;
            }
            b'{' => {
                out.push(Token::LBrace);
                i += 1;
            }
            b'}' => {
                out.push(Token::RBrace);
                i += 1;
            }
            b'=' => {
                if bytes.get(i + 1) == Some(&b'=') {
                    out.push(Token::Eq);
                    i += 2;
                } else {
                    out.push(Token::Assign);
                    i += 1;
                }
            }
            b'!' => {
                if bytes.get(i + 1) == Some(&b'=') {
                    out.push(Token::Ne);
                    i += 2;
                } else {
                    return Err(format!("unexpected '!' at offset {i}"));
                }
            }
            b'<' => {
                if bytes.get(i + 1) == Some(&b'=') {
                    out.push(Token::Le);
                    i += 2;
                } else {
                    out.push(Token::Lt);
                    i += 1;
                }
            }
            b'>' => {
                if bytes.get(i + 1) == Some(&b'=') {
                    out.push(Token::Ge);
                    i += 2;
                } else {
                    out.push(Token::Gt);
                    i += 1;
                }
            }
            b'+' => {
                if bytes.get(i + 1) == Some(&b'=') {
                    out.push(Token::AddEq);
                    i += 2;
                } else {
                    out.push(Token::Plus);
                    i += 1;
                }
            }
            b'-' => {
                if bytes.get(i + 1) == Some(&b'=') {
                    out.push(Token::SubEq);
                    i += 2;
                } else {
                    out.push(Token::Minus);
                    i += 1;
                }
            }
            b'*' => {
                if bytes.get(i + 1) == Some(&b'=') {
                    out.push(Token::MulEq);
                    i += 2;
                } else {
                    out.push(Token::Star);
                    i += 1;
                }
            }
            b'/' => {
                if bytes.get(i + 1) == Some(&b'/') {
                    if bytes.get(i + 2) == Some(&b'=') {
                        out.push(Token::AltEq);
                        i += 3;
                    } else {
                        out.push(Token::Alt);
                        i += 2;
                    }
                } else if bytes.get(i + 1) == Some(&b'=') {
                    out.push(Token::DivEq);
                    i += 2;
                } else {
                    out.push(Token::Slash);
                    i += 1;
                }
            }
            b'%' => {
                if bytes.get(i + 1) == Some(&b'=') {
                    out.push(Token::ModEq);
                    i += 2;
                } else {
                    out.push(Token::Percent);
                    i += 1;
                }
            }
            b'"' => {
                let (s, next) = lex_string(input, i)?;
                out.push(Token::Str(s));
                i = next;
            }
            b'$' => {
                let start = i + 1;
                let mut end = start;
                while end < bytes.len()
                    && (bytes[end].is_ascii_alphanumeric() || bytes[end] == b'_')
                {
                    end += 1;
                }
                if end == start {
                    return Err(format!("expected variable name after '$' at offset {i}"));
                }
                out.push(Token::Var(input[start..end].to_owned()));
                i = end;
            }
            b'0'..=b'9' => {
                let (num, next) = lex_number(input, i)?;
                out.push(Token::Num(num));
                i = next;
            }
            _ if b.is_ascii_alphabetic() || b == b'_' => {
                let start = i;
                while i < bytes.len() && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') {
                    i += 1;
                }
                out.push(Token::Ident(input[start..i].to_owned()));
            }
            _ => {
                return Err(format!(
                    "unexpected character {:?} at offset {i}",
                    input[i..].chars().next().unwrap_or('?')
                ));
            }
        }
    }

    out.push(Token::Eof);
    Ok(out)
}

fn lex_string(input: &str, start: usize) -> Result<(String, usize), String> {
    let mut chars = input[start + 1..].char_indices();
    let mut buf = String::new();
    while let Some((off, ch)) = chars.next() {
        match ch {
            '"' => return Ok((buf, start + 1 + off + 1)),
            '\\' => {
                let Some((_, esc)) = chars.next() else {
                    return Err("unterminated escape sequence in string".to_owned());
                };
                match esc {
                    '"' => buf.push('"'),
                    '\\' => buf.push('\\'),
                    '/' => buf.push('/'),
                    'b' => buf.push('\u{0008}'),
                    'f' => buf.push('\u{000C}'),
                    'n' => buf.push('\n'),
                    'r' => buf.push('\r'),
                    't' => buf.push('\t'),
                    'u' => {
                        let code = lex_hex4(&mut chars)?;
                        if (0xD800..=0xDBFF).contains(&code) {
                            let Some((_, '\\')) = chars.next() else {
                                return Err("unpaired high surrogate in \\u escape".to_owned());
                            };
                            let Some((_, 'u')) = chars.next() else {
                                return Err("unpaired high surrogate in \\u escape".to_owned());
                            };
                            let low = lex_hex4(&mut chars)?;
                            if !(0xDC00..=0xDFFF).contains(&low) {
                                return Err("invalid low surrogate in \\u escape".to_owned());
                            }
                            let cp = 0x10000
                                + (((u32::from(code) - 0xD800) << 10) | (u32::from(low) - 0xDC00));
                            let decoded = char::from_u32(cp)
                                .ok_or_else(|| "invalid unicode code point".to_owned())?;
                            buf.push(decoded);
                        } else {
                            let decoded = char::from_u32(u32::from(code))
                                .ok_or_else(|| "invalid unicode code point".to_owned())?;
                            buf.push(decoded);
                        }
                    }
                    other => {
                        // Preserve unknown escapes verbatim (common in regex strings).
                        buf.push('\\');
                        buf.push(other);
                    }
                }
            }
            c => buf.push(c),
        }
    }
    Err("unterminated string literal".to_owned())
}

fn lex_hex4(chars: &mut std::str::CharIndices<'_>) -> Result<u16, String> {
    let mut val = 0u16;
    for _ in 0..4 {
        let Some((_, ch)) = chars.next() else {
            return Err("truncated \\uXXXX escape".to_owned());
        };
        let digit = ch
            .to_digit(16)
            .ok_or_else(|| format!("invalid hex digit {ch:?} in \\u escape"))?;
        val = (val << 4) | (digit as u16);
    }
    Ok(val)
}

fn lex_number(input: &str, start: usize) -> Result<(Number, usize), String> {
    let bytes = input.as_bytes();
    let mut i = start;
    let mut is_float = false;
    while i < bytes.len() && bytes[i].is_ascii_digit() {
        i += 1;
    }
    if i < bytes.len() && bytes[i] == b'.' && bytes.get(i + 1).is_some_and(u8::is_ascii_digit) {
        is_float = true;
        i += 1;
        while i < bytes.len() && bytes[i].is_ascii_digit() {
            i += 1;
        }
    }
    if i < bytes.len() && matches!(bytes[i], b'e' | b'E') {
        is_float = true;
        i += 1;
        if i < bytes.len() && matches!(bytes[i], b'+' | b'-') {
            i += 1;
        }
        let exp_start = i;
        while i < bytes.len() && bytes[i].is_ascii_digit() {
            i += 1;
        }
        if i == exp_start {
            return Err(format!("invalid exponent in number at offset {start}"));
        }
    }
    let slice = &input[start..i];
    if !is_float {
        if let Ok(n) = slice.parse::<i64>() {
            return Ok((Number::from(n), i));
        }
        if let Ok(n) = slice.parse::<u64>() {
            return Ok((Number::from(n), i));
        }
    }
    let f: f64 = slice
        .parse()
        .map_err(|_| format!("invalid number literal {slice:?}"))?;
    let num = Number::from_f64(f).ok_or_else(|| format!("non-finite number {slice:?}"))?;
    Ok((num, i))
}

// ---------------------------------------------------------------------------
// AST
// ---------------------------------------------------------------------------

#[derive(Clone, Debug)]
enum Expr {
    Identity,
    Recurse,
    Literal(Value),
    Var(String),
    Array(Option<Box<Expr>>),
    Object(Vec<(ObjKey, Expr)>),
    Pipe(Box<Expr>, Box<Expr>),
    Bind {
        source: Box<Expr>,
        var: String,
        body: Box<Expr>,
    },
    Comma(Box<Expr>, Box<Expr>),
    Def {
        name: String,
        params: Vec<String>,
        body: Arc<Expr>,
        rest: Box<Expr>,
    },
    Assign {
        op: AssignOp,
        path: Box<Expr>,
        value: Box<Expr>,
    },
    Binary {
        op: BinOp,
        lhs: Box<Expr>,
        rhs: Box<Expr>,
    },
    Neg(Box<Expr>),
    Field {
        target: Box<Expr>,
        name: String,
        optional: bool,
    },
    Index {
        target: Box<Expr>,
        index: Box<Expr>,
        optional: bool,
    },
    Slice {
        target: Box<Expr>,
        start: Option<Box<Expr>>,
        end: Option<Box<Expr>>,
        optional: bool,
    },
    Iterate {
        target: Box<Expr>,
        optional: bool,
    },
    Optional(Box<Expr>),
    Try {
        body: Box<Expr>,
        catch: Option<Box<Expr>>,
    },
    If {
        cond: Box<Expr>,
        then_br: Box<Expr>,
        else_br: Box<Expr>,
    },
    Reduce {
        source: Box<Expr>,
        var: String,
        init: Box<Expr>,
        update: Box<Expr>,
    },
    Call {
        name: String,
        args: Vec<Expr>,
    },
}

#[derive(Clone, Debug)]
enum ObjKey {
    Static(String),
    Dynamic(Expr),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum AssignOp {
    Set,
    Update,
    Add,
    Sub,
    Mul,
    Div,
    Mod,
    Alt,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum BinOp {
    Alt,
    Or,
    And,
    Eq,
    Ne,
    Lt,
    Le,
    Gt,
    Ge,
    Add,
    Sub,
    Mul,
    Div,
    Mod,
}

// ---------------------------------------------------------------------------
// Recursive-descent parser
// ---------------------------------------------------------------------------

struct Parser<'a> {
    tokens: &'a [Token],
    pos: usize,
    depth: usize,
}

impl<'a> Parser<'a> {
    fn new(tokens: &'a [Token]) -> Self {
        Self {
            tokens,
            pos: 0,
            depth: 0,
        }
    }

    fn peek(&self) -> &Token {
        self.tokens.get(self.pos).unwrap_or(&Token::Eof)
    }

    fn bump(&mut self) -> Token {
        let tok = self.peek().clone();
        if self.pos < self.tokens.len() {
            self.pos += 1;
        }
        tok
    }

    fn is_kw(&self, kw: &str) -> bool {
        matches!(self.peek(), Token::Ident(s) if s == kw)
    }

    fn eat_kw(&mut self, kw: &str) -> bool {
        if self.is_kw(kw) {
            self.pos += 1;
            true
        } else {
            false
        }
    }

    fn expect(&mut self, expected: &Token) -> Result<(), String> {
        if self.peek() == expected {
            self.pos += 1;
            Ok(())
        } else {
            Err(format!("expected {expected:?}, got {:?}", self.peek()))
        }
    }

    fn expect_kw(&mut self, kw: &str) -> Result<(), String> {
        if self.eat_kw(kw) {
            Ok(())
        } else {
            Err(format!("expected keyword {kw:?}, got {:?}", self.peek()))
        }
    }

    fn enter(&mut self) -> Result<(), String> {
        self.depth += 1;
        if self.depth > MAX_PARSE_DEPTH {
            Err("jq expression exceeds maximum nesting depth".to_owned())
        } else {
            Ok(())
        }
    }

    fn leave(&mut self) {
        self.depth = self.depth.saturating_sub(1);
    }

    fn parse_program(&mut self) -> Result<Expr, String> {
        let expr = self.parse_expr()?;
        if *self.peek() != Token::Eof {
            return Err(format!("unexpected trailing token {:?}", self.peek()));
        }
        Ok(expr)
    }

    fn parse_expr(&mut self) -> Result<Expr, String> {
        self.enter()?;
        let res = self.parse_pipe();
        self.leave();
        res
    }

    fn parse_pipe(&mut self) -> Result<Expr, String> {
        if self.eat_kw("def") {
            let Token::Ident(name) = self.bump() else {
                return Err("expected function name after `def`".to_owned());
            };
            let mut params = Vec::new();
            if *self.peek() == Token::LParen {
                self.bump();
                if *self.peek() != Token::RParen {
                    loop {
                        match self.bump() {
                            Token::Ident(p) | Token::Var(p) => params.push(p),
                            other => {
                                return Err(format!("expected parameter name, got {other:?}"));
                            }
                        }
                        if *self.peek() == Token::Semicolon {
                            self.bump();
                        } else {
                            break;
                        }
                    }
                }
                self.expect(&Token::RParen)?;
            }
            self.expect(&Token::Colon)?;
            let body = self.parse_expr()?;
            self.expect(&Token::Semicolon)?;
            let rest = self.parse_expr()?;
            return Ok(Expr::Def {
                name,
                params,
                body: Arc::new(body),
                rest: Box::new(rest),
            });
        }

        let lhs = self.parse_comma()?;
        if self.eat_kw("as") {
            let Token::Var(var) = self.bump() else {
                return Err("expected $variable after `as`".to_owned());
            };
            self.expect(&Token::Pipe)?;
            let body = self.parse_expr()?;
            return Ok(Expr::Bind {
                source: Box::new(lhs),
                var,
                body: Box::new(body),
            });
        }
        if *self.peek() == Token::Pipe {
            self.bump();
            let rhs = self.parse_expr()?;
            return Ok(Expr::Pipe(Box::new(lhs), Box::new(rhs)));
        }
        Ok(lhs)
    }

    fn parse_comma(&mut self) -> Result<Expr, String> {
        let mut expr = self.parse_assign()?;
        while *self.peek() == Token::Comma {
            self.bump();
            let rhs = self.parse_assign()?;
            expr = Expr::Comma(Box::new(expr), Box::new(rhs));
        }
        Ok(expr)
    }

    fn parse_assign(&mut self) -> Result<Expr, String> {
        let lhs = self.parse_alt()?;
        let op = match self.peek() {
            Token::Assign => Some(AssignOp::Set),
            Token::Update => Some(AssignOp::Update),
            Token::AddEq => Some(AssignOp::Add),
            Token::SubEq => Some(AssignOp::Sub),
            Token::MulEq => Some(AssignOp::Mul),
            Token::DivEq => Some(AssignOp::Div),
            Token::ModEq => Some(AssignOp::Mod),
            Token::AltEq => Some(AssignOp::Alt),
            _ => None,
        };
        if let Some(op) = op {
            self.bump();
            let rhs = self.parse_assign()?;
            return Ok(Expr::Assign {
                op,
                path: Box::new(lhs),
                value: Box::new(rhs),
            });
        }
        Ok(lhs)
    }

    fn parse_alt(&mut self) -> Result<Expr, String> {
        let mut lhs = self.parse_or()?;
        while *self.peek() == Token::Alt {
            self.bump();
            let rhs = self.parse_or()?;
            lhs = Expr::Binary {
                op: BinOp::Alt,
                lhs: Box::new(lhs),
                rhs: Box::new(rhs),
            };
        }
        Ok(lhs)
    }

    fn parse_or(&mut self) -> Result<Expr, String> {
        let mut lhs = self.parse_and()?;
        while self.eat_kw("or") {
            let rhs = self.parse_and()?;
            lhs = Expr::Binary {
                op: BinOp::Or,
                lhs: Box::new(lhs),
                rhs: Box::new(rhs),
            };
        }
        Ok(lhs)
    }

    fn parse_and(&mut self) -> Result<Expr, String> {
        let mut lhs = self.parse_cmp()?;
        while self.eat_kw("and") {
            let rhs = self.parse_cmp()?;
            lhs = Expr::Binary {
                op: BinOp::And,
                lhs: Box::new(lhs),
                rhs: Box::new(rhs),
            };
        }
        Ok(lhs)
    }

    fn parse_cmp(&mut self) -> Result<Expr, String> {
        let mut lhs = self.parse_add()?;
        loop {
            let op = match self.peek() {
                Token::Eq => BinOp::Eq,
                Token::Ne => BinOp::Ne,
                Token::Lt => BinOp::Lt,
                Token::Le => BinOp::Le,
                Token::Gt => BinOp::Gt,
                Token::Ge => BinOp::Ge,
                _ => break,
            };
            self.bump();
            let rhs = self.parse_add()?;
            lhs = Expr::Binary {
                op,
                lhs: Box::new(lhs),
                rhs: Box::new(rhs),
            };
        }
        Ok(lhs)
    }

    fn parse_add(&mut self) -> Result<Expr, String> {
        let mut lhs = self.parse_mul()?;
        loop {
            let op = match self.peek() {
                Token::Plus => BinOp::Add,
                Token::Minus => BinOp::Sub,
                _ => break,
            };
            self.bump();
            let rhs = self.parse_mul()?;
            lhs = Expr::Binary {
                op,
                lhs: Box::new(lhs),
                rhs: Box::new(rhs),
            };
        }
        Ok(lhs)
    }

    fn parse_mul(&mut self) -> Result<Expr, String> {
        let mut lhs = self.parse_unary()?;
        loop {
            let op = match self.peek() {
                Token::Star => BinOp::Mul,
                Token::Slash => BinOp::Div,
                Token::Percent => BinOp::Mod,
                _ => break,
            };
            self.bump();
            let rhs = self.parse_unary()?;
            lhs = Expr::Binary {
                op,
                lhs: Box::new(lhs),
                rhs: Box::new(rhs),
            };
        }
        Ok(lhs)
    }

    fn parse_unary(&mut self) -> Result<Expr, String> {
        if *self.peek() == Token::Minus {
            self.bump();
            let inner = self.parse_unary()?;
            return Ok(Expr::Neg(Box::new(inner)));
        }
        if self.eat_kw("try") {
            let body = self.parse_unary()?;
            let catch = if self.eat_kw("catch") {
                Some(Box::new(self.parse_unary()?))
            } else {
                None
            };
            return Ok(Expr::Try {
                body: Box::new(body),
                catch,
            });
        }
        self.parse_postfix()
    }

    fn parse_postfix(&mut self) -> Result<Expr, String> {
        let mut expr = self.parse_primary()?;
        loop {
            match self.peek().clone() {
                Token::Field(name) => {
                    self.bump();
                    let optional = if *self.peek() == Token::Question {
                        self.bump();
                        true
                    } else {
                        false
                    };
                    expr = Expr::Field {
                        target: Box::new(expr),
                        name,
                        optional,
                    };
                }
                Token::LBracket => {
                    self.bump();
                    if *self.peek() == Token::RBracket {
                        self.bump();
                        let optional = if *self.peek() == Token::Question {
                            self.bump();
                            true
                        } else {
                            false
                        };
                        expr = Expr::Iterate {
                            target: Box::new(expr),
                            optional,
                        };
                    } else if *self.peek() == Token::Colon {
                        self.bump();
                        let end = if *self.peek() == Token::RBracket {
                            None
                        } else {
                            Some(Box::new(self.parse_expr()?))
                        };
                        self.expect(&Token::RBracket)?;
                        let optional = if *self.peek() == Token::Question {
                            self.bump();
                            true
                        } else {
                            false
                        };
                        expr = Expr::Slice {
                            target: Box::new(expr),
                            start: None,
                            end,
                            optional,
                        };
                    } else {
                        let first = self.parse_expr()?;
                        if *self.peek() == Token::Colon {
                            self.bump();
                            let end = if *self.peek() == Token::RBracket {
                                None
                            } else {
                                Some(Box::new(self.parse_expr()?))
                            };
                            self.expect(&Token::RBracket)?;
                            let optional = if *self.peek() == Token::Question {
                                self.bump();
                                true
                            } else {
                                false
                            };
                            expr = Expr::Slice {
                                target: Box::new(expr),
                                start: Some(Box::new(first)),
                                end,
                                optional,
                            };
                        } else {
                            self.expect(&Token::RBracket)?;
                            let optional = if *self.peek() == Token::Question {
                                self.bump();
                                true
                            } else {
                                false
                            };
                            expr = Expr::Index {
                                target: Box::new(expr),
                                index: Box::new(first),
                                optional,
                            };
                        }
                    }
                }
                Token::Question => {
                    self.bump();
                    expr = Expr::Optional(Box::new(expr));
                }
                _ => break,
            }
        }
        Ok(expr)
    }

    fn parse_primary(&mut self) -> Result<Expr, String> {
        match self.peek().clone() {
            Token::Field(name) => {
                self.bump();
                let optional = if *self.peek() == Token::Question {
                    self.bump();
                    true
                } else {
                    false
                };
                Ok(Expr::Field {
                    target: Box::new(Expr::Identity),
                    name,
                    optional,
                })
            }
            Token::Dot => {
                self.bump();
                Ok(Expr::Identity)
            }
            Token::DotDot => {
                self.bump();
                Ok(Expr::Recurse)
            }
            Token::Var(v) => {
                self.bump();
                Ok(Expr::Var(v))
            }
            Token::Str(s) => {
                self.bump();
                Ok(Expr::Literal(Value::String(s)))
            }
            Token::Num(n) => {
                self.bump();
                Ok(Expr::Literal(Value::Number(n)))
            }
            Token::LParen => {
                self.bump();
                let inner = self.parse_expr()?;
                self.expect(&Token::RParen)?;
                Ok(inner)
            }
            Token::LBracket => {
                self.bump();
                if *self.peek() == Token::RBracket {
                    self.bump();
                    Ok(Expr::Array(None))
                } else {
                    let inner = self.parse_expr()?;
                    self.expect(&Token::RBracket)?;
                    Ok(Expr::Array(Some(Box::new(inner))))
                }
            }
            Token::LBrace => self.parse_object(),
            Token::Ident(ref kw) if kw == "null" => {
                self.bump();
                Ok(Expr::Literal(Value::Null))
            }
            Token::Ident(ref kw) if kw == "true" => {
                self.bump();
                Ok(Expr::Literal(Value::Bool(true)))
            }
            Token::Ident(ref kw) if kw == "false" => {
                self.bump();
                Ok(Expr::Literal(Value::Bool(false)))
            }
            Token::Ident(ref kw) if kw == "if" => self.parse_if(),
            Token::Ident(ref kw) if kw == "reduce" => self.parse_reduce(),
            Token::Ident(ref kw)
                if matches!(
                    kw.as_str(),
                    "then" | "elif" | "else" | "end" | "as" | "and" | "or" | "catch"
                ) =>
            {
                Err(format!("unexpected keyword {kw:?}"))
            }
            Token::Ident(name) => {
                self.bump();
                let mut args = Vec::new();
                if *self.peek() == Token::LParen {
                    self.bump();
                    if *self.peek() != Token::RParen {
                        loop {
                            args.push(self.parse_expr()?);
                            if *self.peek() == Token::Semicolon {
                                self.bump();
                            } else {
                                break;
                            }
                        }
                    }
                    self.expect(&Token::RParen)?;
                }
                Ok(Expr::Call { name, args })
            }
            other => Err(format!("unexpected token {other:?}")),
        }
    }

    fn parse_if(&mut self) -> Result<Expr, String> {
        self.expect_kw("if")?;
        let cond = self.parse_expr()?;
        self.expect_kw("then")?;
        let then_br = self.parse_expr()?;
        let else_br = self.parse_elif_or_else()?;
        Ok(Expr::If {
            cond: Box::new(cond),
            then_br: Box::new(then_br),
            else_br: Box::new(else_br),
        })
    }

    fn parse_elif_or_else(&mut self) -> Result<Expr, String> {
        if self.eat_kw("elif") {
            let cond = self.parse_expr()?;
            self.expect_kw("then")?;
            let then_br = self.parse_expr()?;
            let else_br = self.parse_elif_or_else()?;
            Ok(Expr::If {
                cond: Box::new(cond),
                then_br: Box::new(then_br),
                else_br: Box::new(else_br),
            })
        } else if self.eat_kw("else") {
            let else_br = self.parse_expr()?;
            self.expect_kw("end")?;
            Ok(else_br)
        } else {
            self.expect_kw("end")?;
            Ok(Expr::Identity)
        }
    }

    fn parse_reduce(&mut self) -> Result<Expr, String> {
        self.expect_kw("reduce")?;
        // In `reduce EXPR as $var (INIT; UPDATE)`, EXPR stops before `as`.
        let source = self.parse_comma()?;
        self.expect_kw("as")?;
        let Token::Var(var) = self.bump() else {
            return Err("expected $variable in `reduce`".to_owned());
        };
        self.expect(&Token::LParen)?;
        let init = self.parse_expr()?;
        self.expect(&Token::Semicolon)?;
        let update = self.parse_expr()?;
        self.expect(&Token::RParen)?;
        Ok(Expr::Reduce {
            source: Box::new(source),
            var,
            init: Box::new(init),
            update: Box::new(update),
        })
    }

    fn parse_object(&mut self) -> Result<Expr, String> {
        self.expect(&Token::LBrace)?;
        let mut entries = Vec::new();
        while *self.peek() != Token::RBrace {
            let (key, val) = match self.peek().clone() {
                Token::LParen => {
                    self.bump();
                    let kexpr = self.parse_expr()?;
                    self.expect(&Token::RParen)?;
                    self.expect(&Token::Colon)?;
                    let vexpr = self.parse_assign()?;
                    (ObjKey::Dynamic(kexpr), vexpr)
                }
                Token::Str(s) => {
                    self.bump();
                    if *self.peek() == Token::Colon {
                        self.bump();
                        (ObjKey::Static(s), self.parse_assign()?)
                    } else {
                        let vexpr = Expr::Field {
                            target: Box::new(Expr::Identity),
                            name: s.clone(),
                            optional: false,
                        };
                        (ObjKey::Static(s), vexpr)
                    }
                }
                Token::Ident(name) => {
                    self.bump();
                    if *self.peek() == Token::Colon {
                        self.bump();
                        (ObjKey::Static(name), self.parse_assign()?)
                    } else {
                        let vexpr = Expr::Field {
                            target: Box::new(Expr::Identity),
                            name: name.clone(),
                            optional: false,
                        };
                        (ObjKey::Static(name), vexpr)
                    }
                }
                Token::Var(var) => {
                    self.bump();
                    if *self.peek() == Token::Colon {
                        self.bump();
                        let vexpr = self.parse_assign()?;
                        (ObjKey::Dynamic(Expr::Var(var)), vexpr)
                    } else {
                        (ObjKey::Static(var.clone()), Expr::Var(var))
                    }
                }
                other => {
                    return Err(format!("invalid object key token {other:?}"));
                }
            };
            entries.push((key, val));
            if *self.peek() == Token::Comma {
                self.bump();
                // Allow trailing comma before `}`.
                if *self.peek() == Token::RBrace {
                    break;
                }
            } else {
                break;
            }
        }
        self.expect(&Token::RBrace)?;
        Ok(Expr::Object(entries))
    }
}

// ---------------------------------------------------------------------------
// Evaluator
// ---------------------------------------------------------------------------

#[derive(Clone)]
struct UserDef {
    params: Vec<String>,
    body: Arc<Expr>,
}

#[derive(Clone, Default)]
struct Env {
    vars: HashMap<String, Value>,
    defs: HashMap<(String, usize), UserDef>,
    filter_args: HashMap<String, Arc<Expr>>,
}

struct EvalBudget {
    steps: usize,
    depth: usize,
}

impl EvalBudget {
    fn new() -> Self {
        Self { steps: 0, depth: 0 }
    }

    fn tick(&mut self) -> Result<(), String> {
        self.steps += 1;
        if self.steps > MAX_EVAL_STEPS {
            Err("jq evaluation step limit exceeded".to_owned())
        } else {
            Ok(())
        }
    }

    fn enter(&mut self) -> Result<(), String> {
        self.depth += 1;
        if self.depth > MAX_EVAL_DEPTH {
            Err("jq evaluation recursion depth exceeded".to_owned())
        } else {
            Ok(())
        }
    }

    fn leave(&mut self) {
        self.depth = self.depth.saturating_sub(1);
    }
}

fn push_bounded(out: &mut Vec<Value>, val: Value) -> Result<(), String> {
    if out.len() >= MAX_STREAM_OUTPUTS {
        return Err("jq output stream limit exceeded".to_owned());
    }
    out.push(val);
    Ok(())
}

fn is_truthy(v: &Value) -> bool {
    !matches!(v, Value::Null | Value::Bool(false))
}

fn eval(
    expr: &Expr,
    input: &Value,
    env: &Env,
    budget: &mut EvalBudget,
) -> Result<Vec<Value>, String> {
    budget.tick()?;
    budget.enter()?;
    let result = eval_inner(expr, input, env, budget);
    budget.leave();
    result
}

fn eval_inner(
    expr: &Expr,
    input: &Value,
    env: &Env,
    budget: &mut EvalBudget,
) -> Result<Vec<Value>, String> {
    match expr {
        Expr::Identity => Ok(vec![input.clone()]),
        Expr::Recurse => {
            let mut out = Vec::new();
            collect_recurse(input, &mut out, budget)?;
            Ok(out)
        }
        Expr::Literal(v) => Ok(vec![v.clone()]),
        Expr::Var(name) => env
            .vars
            .get(name)
            .cloned()
            .map(|v| vec![v])
            .ok_or_else(|| format!("undefined variable ${name}")),
        Expr::Array(None) => Ok(vec![Value::Array(Vec::new())]),
        Expr::Array(Some(inner)) => {
            let items = eval(inner, input, env, budget)?;
            Ok(vec![Value::Array(items)])
        }
        Expr::Object(entries) => eval_object(entries, input, env, budget),
        Expr::Pipe(lhs, rhs) => {
            let mids = eval(lhs, input, env, budget)?;
            let mut out = Vec::new();
            for m in mids {
                for v in eval(rhs, &m, env, budget)? {
                    push_bounded(&mut out, v)?;
                }
            }
            Ok(out)
        }
        Expr::Bind { source, var, body } => {
            let vals = eval(source, input, env, budget)?;
            let mut out = Vec::new();
            for val in vals {
                let mut child = env.clone();
                child.vars.insert(var.clone(), val);
                for v in eval(body, input, &child, budget)? {
                    push_bounded(&mut out, v)?;
                }
            }
            Ok(out)
        }
        Expr::Comma(lhs, rhs) => {
            let mut out = eval(lhs, input, env, budget)?;
            for v in eval(rhs, input, env, budget)? {
                push_bounded(&mut out, v)?;
            }
            Ok(out)
        }
        Expr::Def {
            name,
            params,
            body,
            rest,
        } => {
            let mut child = env.clone();
            child.defs.insert(
                (name.clone(), params.len()),
                UserDef {
                    params: params.clone(),
                    body: Arc::clone(body),
                },
            );
            eval(rest, input, &child, budget)
        }
        Expr::Assign { op, path, value } => eval_assign(*op, path, value, input, env, budget),
        Expr::Binary { op, lhs, rhs } => eval_binary(*op, lhs, rhs, input, env, budget),
        Expr::Neg(inner) => {
            let vals = eval(inner, input, env, budget)?;
            let mut out = Vec::with_capacity(vals.len());
            for v in vals {
                let Value::Number(n) = v else {
                    return Err(format!("cannot negate {}", jq_type_name(&v)));
                };
                if let Some(i) = n.as_i64().and_then(i64::checked_neg) {
                    out.push(Value::Number(Number::from(i)));
                } else {
                    let f = -n.as_f64().unwrap_or(0.0);
                    let num =
                        Number::from_f64(f).ok_or_else(|| "non-finite negation".to_owned())?;
                    out.push(Value::Number(num));
                }
            }
            Ok(out)
        }
        Expr::Field {
            target,
            name,
            optional,
        } => {
            let targets = eval(target, input, env, budget)?;
            let mut out = Vec::new();
            for t in targets {
                match t {
                    Value::Object(map) => {
                        push_bounded(&mut out, map.get(name).cloned().unwrap_or(Value::Null))?;
                    }
                    Value::Null => push_bounded(&mut out, Value::Null)?,
                    other if *optional => {
                        let _ = other;
                    }
                    other => {
                        return Err(format!(
                            "cannot index {} with string {name:?}",
                            jq_type_name(&other)
                        ));
                    }
                }
            }
            Ok(out)
        }
        Expr::Index {
            target,
            index,
            optional,
        } => {
            let targets = eval(target, input, env, budget)?;
            let indices = eval(index, input, env, budget)?;
            let mut out = Vec::new();
            for t in &targets {
                for idx in &indices {
                    match index_value(t, idx) {
                        Ok(v) => push_bounded(&mut out, v)?,
                        Err(_) if *optional => {}
                        Err(e) => return Err(e),
                    }
                }
            }
            Ok(out)
        }
        Expr::Slice {
            target,
            start,
            end,
            optional,
        } => {
            let targets = eval(target, input, env, budget)?;
            let starts = match start {
                Some(s) => eval(s, input, env, budget)?,
                None => vec![Value::Null],
            };
            let ends = match end {
                Some(e) => eval(e, input, env, budget)?,
                None => vec![Value::Null],
            };
            let mut out = Vec::new();
            for t in &targets {
                for s in &starts {
                    for e in &ends {
                        match slice_value(t, s, e) {
                            Ok(v) => push_bounded(&mut out, v)?,
                            Err(_) if *optional => {}
                            Err(err) => return Err(err),
                        }
                    }
                }
            }
            Ok(out)
        }
        Expr::Iterate { target, optional } => {
            let targets = eval(target, input, env, budget)?;
            let mut out = Vec::new();
            for t in targets {
                match t {
                    Value::Array(items) => {
                        for item in items {
                            push_bounded(&mut out, item)?;
                        }
                    }
                    Value::Object(map) => {
                        for (_, v) in map {
                            push_bounded(&mut out, v)?;
                        }
                    }
                    _ if *optional => {}
                    other => {
                        return Err(format!("cannot iterate over {}", jq_type_name(&other)));
                    }
                }
            }
            Ok(out)
        }
        Expr::Optional(inner) => match eval(inner, input, env, budget) {
            Ok(vals) => Ok(vals),
            Err(_) => Ok(Vec::new()),
        },
        Expr::Try { body, catch } => match eval(body, input, env, budget) {
            Ok(vals) => Ok(vals),
            Err(err_msg) => match catch {
                Some(handler) => eval(handler, &Value::String(err_msg), env, budget),
                None => Ok(Vec::new()),
            },
        },
        Expr::If {
            cond,
            then_br,
            else_br,
        } => {
            let conds = eval(cond, input, env, budget)?;
            let mut out = Vec::new();
            for c in conds {
                let branch = if is_truthy(&c) { then_br } else { else_br };
                for v in eval(branch, input, env, budget)? {
                    push_bounded(&mut out, v)?;
                }
            }
            Ok(out)
        }
        Expr::Reduce {
            source,
            var,
            init,
            update,
        } => {
            let mut acc = eval(init, input, env, budget)?
                .into_iter()
                .next()
                .unwrap_or(Value::Null);
            let items = eval(source, input, env, budget)?;
            for item in items {
                let mut child = env.clone();
                child.vars.insert(var.clone(), item);
                acc = eval(update, &acc, &child, budget)?
                    .into_iter()
                    .next()
                    .unwrap_or(Value::Null);
            }
            Ok(vec![acc])
        }
        Expr::Call { name, args } => eval_call(name, args, input, env, budget),
    }
}

fn collect_recurse(
    val: &Value,
    out: &mut Vec<Value>,
    budget: &mut EvalBudget,
) -> Result<(), String> {
    budget.tick()?;
    budget.enter()?;
    push_bounded(out, val.clone())?;
    match val {
        Value::Array(items) => {
            for item in items {
                collect_recurse(item, out, budget)?;
            }
        }
        Value::Object(map) => {
            for (_, v) in map {
                collect_recurse(v, out, budget)?;
            }
        }
        _ => {}
    }
    budget.leave();
    Ok(())
}

fn eval_object(
    entries: &[(ObjKey, Expr)],
    input: &Value,
    env: &Env,
    budget: &mut EvalBudget,
) -> Result<Vec<Value>, String> {
    let mut maps = vec![Map::new()];
    for (key, val_expr) in entries {
        let keys: Vec<String> = match key {
            ObjKey::Static(s) => vec![s.clone()],
            ObjKey::Dynamic(kexpr) => eval(kexpr, input, env, budget)?
                .into_iter()
                .map(|v| match v {
                    Value::String(s) => Ok(s),
                    other => Err(format!("cannot use {} as object key", jq_type_name(&other))),
                })
                .collect::<Result<Vec<_>, _>>()?,
        };
        let vals = eval(val_expr, input, env, budget)?;
        let mut next = Vec::new();
        for base in &maps {
            for k in &keys {
                for v in &vals {
                    if next.len() >= MAX_STREAM_OUTPUTS {
                        return Err("jq object construction exceeded output limit".to_owned());
                    }
                    let mut m = base.clone();
                    m.insert(k.clone(), v.clone());
                    next.push(m);
                }
            }
        }
        maps = next;
        if maps.is_empty() {
            return Ok(Vec::new());
        }
    }
    Ok(maps.into_iter().map(Value::Object).collect())
}

fn eval_binary(
    op: BinOp,
    lhs_expr: &Expr,
    rhs_expr: &Expr,
    input: &Value,
    env: &Env,
    budget: &mut EvalBudget,
) -> Result<Vec<Value>, String> {
    match op {
        BinOp::Alt => {
            let lhs = eval(lhs_expr, input, env, budget)?;
            let truthy: Vec<Value> = lhs.into_iter().filter(is_truthy).collect();
            if !truthy.is_empty() {
                Ok(truthy)
            } else {
                eval(rhs_expr, input, env, budget)
            }
        }
        BinOp::And => {
            let lhs = eval(lhs_expr, input, env, budget)?;
            let mut out = Vec::new();
            for lv in lhs {
                if !is_truthy(&lv) {
                    push_bounded(&mut out, Value::Bool(false))?;
                } else {
                    for rv in eval(rhs_expr, input, env, budget)? {
                        push_bounded(&mut out, Value::Bool(is_truthy(&rv)))?;
                    }
                }
            }
            Ok(out)
        }
        BinOp::Or => {
            let lhs = eval(lhs_expr, input, env, budget)?;
            let mut out = Vec::new();
            for lv in lhs {
                if is_truthy(&lv) {
                    push_bounded(&mut out, Value::Bool(true))?;
                } else {
                    for rv in eval(rhs_expr, input, env, budget)? {
                        push_bounded(&mut out, Value::Bool(is_truthy(&rv)))?;
                    }
                }
            }
            Ok(out)
        }
        _ => {
            let lhs = eval(lhs_expr, input, env, budget)?;
            let rhs = eval(rhs_expr, input, env, budget)?;
            let mut out = Vec::new();
            for lv in &lhs {
                for rv in &rhs {
                    let res = apply_binop(op, lv, rv)?;
                    push_bounded(&mut out, res)?;
                }
            }
            Ok(out)
        }
    }
}

fn apply_binop(op: BinOp, lv: &Value, rv: &Value) -> Result<Value, String> {
    match op {
        BinOp::Eq => Ok(Value::Bool(jq_eq(lv, rv))),
        BinOp::Ne => Ok(Value::Bool(!jq_eq(lv, rv))),
        BinOp::Lt => Ok(Value::Bool(jq_cmp(lv, rv).is_lt())),
        BinOp::Le => Ok(Value::Bool(jq_cmp(lv, rv).is_le())),
        BinOp::Gt => Ok(Value::Bool(jq_cmp(lv, rv).is_gt())),
        BinOp::Ge => Ok(Value::Bool(jq_cmp(lv, rv).is_ge())),
        BinOp::Add => jq_add(lv, rv),
        BinOp::Sub => jq_sub(lv, rv),
        BinOp::Mul => jq_mul(lv, rv),
        BinOp::Div => jq_div(lv, rv),
        BinOp::Mod => jq_mod(lv, rv),
        BinOp::Alt | BinOp::Or | BinOp::And => unreachable!(),
    }
}

fn jq_type_name(v: &Value) -> &'static str {
    match v {
        Value::Null => "null",
        Value::Bool(_) => "boolean",
        Value::Number(_) => "number",
        Value::String(_) => "string",
        Value::Array(_) => "array",
        Value::Object(_) => "object",
    }
}

fn jq_type_rank(v: &Value) -> u8 {
    match v {
        Value::Null => 0,
        Value::Bool(false) => 1,
        Value::Bool(true) => 2,
        Value::Number(_) => 3,
        Value::String(_) => 4,
        Value::Array(_) => 5,
        Value::Object(_) => 6,
    }
}

fn jq_eq(a: &Value, b: &Value) -> bool {
    match (a, b) {
        (Value::Number(na), Value::Number(nb)) => {
            if let (Some(ia), Some(ib)) = (na.as_i64(), nb.as_i64()) {
                ia == ib
            } else {
                na.as_f64().unwrap_or(f64::NAN) == nb.as_f64().unwrap_or(f64::NAN)
            }
        }
        (Value::Array(aa), Value::Array(ab)) => {
            aa.len() == ab.len() && aa.iter().zip(ab.iter()).all(|(x, y)| jq_eq(x, y))
        }
        (Value::Object(oa), Value::Object(ob)) => {
            oa.len() == ob.len()
                && oa
                    .iter()
                    .all(|(k, va)| ob.get(k).is_some_and(|vb| jq_eq(va, vb)))
        }
        _ => a == b,
    }
}

fn jq_cmp(a: &Value, b: &Value) -> std::cmp::Ordering {
    use std::cmp::Ordering;
    let ra = jq_type_rank(a);
    let rb = jq_type_rank(b);
    if ra != rb {
        return ra.cmp(&rb);
    }
    match (a, b) {
        (Value::Number(na), Value::Number(nb)) => {
            let fa = na.as_f64().unwrap_or(0.0);
            let fb = nb.as_f64().unwrap_or(0.0);
            fa.total_cmp(&fb)
        }
        (Value::String(sa), Value::String(sb)) => sa.cmp(sb),
        (Value::Array(aa), Value::Array(ab)) => {
            for (x, y) in aa.iter().zip(ab.iter()) {
                let ord = jq_cmp(x, y);
                if ord != Ordering::Equal {
                    return ord;
                }
            }
            aa.len().cmp(&ab.len())
        }
        (Value::Object(oa), Value::Object(ob)) => {
            let mut ka: Vec<&String> = oa.keys().collect();
            let mut kb: Vec<&String> = ob.keys().collect();
            ka.sort();
            kb.sort();
            let ord = ka.cmp(&kb);
            if ord != Ordering::Equal {
                return ord;
            }
            for k in ka {
                let vord = jq_cmp(&oa[k], &ob[k]);
                if vord != Ordering::Equal {
                    return vord;
                }
            }
            Ordering::Equal
        }
        _ => Ordering::Equal,
    }
}

fn jq_add(a: &Value, b: &Value) -> Result<Value, String> {
    match (a, b) {
        (Value::Null, x) | (x, Value::Null) => Ok(x.clone()),
        (Value::Number(na), Value::Number(nb)) => {
            if let (Some(ia), Some(ib)) = (na.as_i64(), nb.as_i64())
                && let Some(sum) = ia.checked_add(ib)
            {
                return Ok(Value::Number(Number::from(sum)));
            }
            let sum = na.as_f64().unwrap_or(0.0) + nb.as_f64().unwrap_or(0.0);
            Number::from_f64(sum)
                .map(Value::Number)
                .ok_or_else(|| "non-finite addition".to_owned())
        }
        (Value::String(sa), Value::String(sb)) => Ok(Value::String(format!("{sa}{sb}"))),
        (Value::Array(aa), Value::Array(ab)) => {
            let mut out = Vec::with_capacity(aa.len() + ab.len());
            out.extend(aa.iter().cloned());
            out.extend(ab.iter().cloned());
            Ok(Value::Array(out))
        }
        (Value::Object(oa), Value::Object(ob)) => {
            let mut out = oa.clone();
            for (k, v) in ob {
                out.insert(k.clone(), v.clone());
            }
            Ok(Value::Object(out))
        }
        _ => Err(format!(
            "cannot add {} and {}",
            jq_type_name(a),
            jq_type_name(b)
        )),
    }
}

fn jq_sub(a: &Value, b: &Value) -> Result<Value, String> {
    match (a, b) {
        (Value::Number(na), Value::Number(nb)) => {
            if let (Some(ia), Some(ib)) = (na.as_i64(), nb.as_i64())
                && let Some(diff) = ia.checked_sub(ib)
            {
                return Ok(Value::Number(Number::from(diff)));
            }
            let diff = na.as_f64().unwrap_or(0.0) - nb.as_f64().unwrap_or(0.0);
            Number::from_f64(diff)
                .map(Value::Number)
                .ok_or_else(|| "non-finite subtraction".to_owned())
        }
        (Value::Array(aa), Value::Array(ab)) => Ok(Value::Array(
            aa.iter()
                .filter(|item| !ab.iter().any(|rm| jq_eq(item, rm)))
                .cloned()
                .collect(),
        )),
        _ => Err(format!(
            "cannot subtract {} and {}",
            jq_type_name(a),
            jq_type_name(b)
        )),
    }
}

fn jq_mul(a: &Value, b: &Value) -> Result<Value, String> {
    match (a, b) {
        (Value::Number(na), Value::Number(nb)) => {
            if let (Some(ia), Some(ib)) = (na.as_i64(), nb.as_i64())
                && let Some(prod) = ia.checked_mul(ib)
            {
                return Ok(Value::Number(Number::from(prod)));
            }
            let prod = na.as_f64().unwrap_or(0.0) * nb.as_f64().unwrap_or(0.0);
            Number::from_f64(prod)
                .map(Value::Number)
                .ok_or_else(|| "non-finite multiplication".to_owned())
        }
        (Value::String(s), Value::Number(n)) | (Value::Number(n), Value::String(s)) => {
            let count = n.as_f64().unwrap_or(0.0);
            if count <= 0.0 || !count.is_finite() {
                return Ok(Value::Null);
            }
            let times = count as usize;
            if s.len().saturating_mul(times) > MAX_STRING_REPEAT {
                return Err("string repetition exceeds limit".to_owned());
            }
            Ok(Value::String(s.repeat(times)))
        }
        (Value::Object(oa), Value::Object(ob)) => Ok(Value::Object(deep_merge_objects(oa, ob, 0)?)),
        _ => Err(format!(
            "cannot multiply {} and {}",
            jq_type_name(a),
            jq_type_name(b)
        )),
    }
}

fn deep_merge_objects(
    a: &Map<String, Value>,
    b: &Map<String, Value>,
    depth: usize,
) -> Result<Map<String, Value>, String> {
    if depth > MAX_EVAL_DEPTH {
        return Err("object merge depth exceeded".to_owned());
    }
    let mut out = a.clone();
    for (k, vb) in b {
        match (out.get(k), vb) {
            (Some(Value::Object(oa)), Value::Object(ob)) => {
                let merged = deep_merge_objects(oa, ob, depth + 1)?;
                out.insert(k.clone(), Value::Object(merged));
            }
            _ => {
                out.insert(k.clone(), vb.clone());
            }
        }
    }
    Ok(out)
}

fn jq_div(a: &Value, b: &Value) -> Result<Value, String> {
    match (a, b) {
        (Value::Number(na), Value::Number(nb)) => {
            let denom = nb.as_f64().unwrap_or(0.0);
            if denom == 0.0 {
                return Err("division by zero".to_owned());
            }
            let q = na.as_f64().unwrap_or(0.0) / denom;
            Number::from_f64(q)
                .map(Value::Number)
                .ok_or_else(|| "non-finite division".to_owned())
        }
        (Value::String(s), Value::String(sep)) => Ok(Value::Array(
            s.split(sep.as_str())
                .map(|part| Value::String(part.to_owned()))
                .collect(),
        )),
        _ => Err(format!(
            "cannot divide {} and {}",
            jq_type_name(a),
            jq_type_name(b)
        )),
    }
}

fn jq_mod(a: &Value, b: &Value) -> Result<Value, String> {
    match (a, b) {
        (Value::Number(na), Value::Number(nb)) => {
            let denom = nb.as_i64().unwrap_or(0);
            if denom == 0 {
                return Err("modulo by zero".to_owned());
            }
            let num = na.as_i64().unwrap_or(0);
            Ok(Value::Number(Number::from(num.wrapping_rem(denom))))
        }
        _ => Err(format!(
            "cannot modulo {} and {}",
            jq_type_name(a),
            jq_type_name(b)
        )),
    }
}

fn index_value(target: &Value, idx: &Value) -> Result<Value, String> {
    match (target, idx) {
        (Value::Null, _) => Ok(Value::Null),
        (Value::Object(map), Value::String(k)) => Ok(map.get(k).cloned().unwrap_or(Value::Null)),
        (Value::Array(arr), Value::Number(n)) => {
            let Some(i) = n.as_i64() else {
                return Ok(Value::Null);
            };
            let pos = resolve_array_index(arr.len(), i);
            Ok(pos.and_then(|p| arr.get(p)).cloned().unwrap_or(Value::Null))
        }
        _ => Err(format!(
            "cannot index {} with {}",
            jq_type_name(target),
            jq_type_name(idx)
        )),
    }
}

fn slice_value(target: &Value, start: &Value, end: &Value) -> Result<Value, String> {
    let parse_opt_idx = |v: &Value| -> Result<Option<i64>, String> {
        match v {
            Value::Null => Ok(None),
            Value::Number(n) => Ok(n.as_i64().or_else(|| n.as_f64().map(|f| f as i64))),
            other => Err(format!(
                "slice index must be number, got {}",
                jq_type_name(other)
            )),
        }
    };
    let s_idx = parse_opt_idx(start)?;
    let e_idx = parse_opt_idx(end)?;
    let clamp = |idx: i64, len: usize| -> usize {
        if idx < 0 {
            len.saturating_sub(idx.unsigned_abs() as usize)
        } else {
            (idx as usize).min(len)
        }
    };
    match target {
        Value::Null => Ok(Value::Null),
        Value::Array(arr) => {
            let s = s_idx.map_or(0, |i| clamp(i, arr.len()));
            let e = e_idx.map_or(arr.len(), |i| clamp(i, arr.len()));
            if s >= e {
                Ok(Value::Array(Vec::new()))
            } else {
                Ok(Value::Array(arr[s..e].to_vec()))
            }
        }
        Value::String(text) => {
            let chars: Vec<char> = text.chars().collect();
            let s = s_idx.map_or(0, |i| clamp(i, chars.len()));
            let e = e_idx.map_or(chars.len(), |i| clamp(i, chars.len()));
            if s >= e {
                Ok(Value::String(String::new()))
            } else {
                Ok(Value::String(chars[s..e].iter().collect()))
            }
        }
        other => Err(format!("cannot slice {}", jq_type_name(other))),
    }
}

fn resolve_array_index(len: usize, idx: i64) -> Option<usize> {
    if idx >= 0 {
        let u = idx as usize;
        (u < len).then_some(u)
    } else {
        len.checked_sub(idx.unsigned_abs() as usize)
    }
}

// ---------------------------------------------------------------------------
// Path-based update & delete (`=`, `|=`, `+=`, `del(...)`)
// ---------------------------------------------------------------------------

fn eval_assign(
    op: AssignOp,
    path_expr: &Expr,
    value_expr: &Expr,
    input: &Value,
    env: &Env,
    budget: &mut EvalBudget,
) -> Result<Vec<Value>, String> {
    match op {
        AssignOp::Update => {
            let updated = update_path(
                input.clone(),
                path_expr,
                input,
                env,
                budget,
                &mut |cur, b| eval(value_expr, &cur, env, b).map(|v| v.into_iter().next()),
            )?;
            Ok(updated.into_iter().collect())
        }
        AssignOp::Set => {
            let rhs_vals = eval(value_expr, input, env, budget)?;
            if rhs_vals.is_empty() {
                let updated =
                    update_path(input.clone(), path_expr, input, env, budget, &mut |_, _| {
                        Ok(None)
                    })?;
                return Ok(updated.into_iter().collect());
            }
            let mut out = Vec::with_capacity(rhs_vals.len());
            for rhs in rhs_vals {
                let updated =
                    update_path(input.clone(), path_expr, input, env, budget, &mut |_, _| {
                        Ok(Some(rhs.clone()))
                    })?;
                if let Some(v) = updated {
                    push_bounded(&mut out, v)?;
                }
            }
            Ok(out)
        }
        AssignOp::Add
        | AssignOp::Sub
        | AssignOp::Mul
        | AssignOp::Div
        | AssignOp::Mod
        | AssignOp::Alt => {
            let rhs_vals = eval(value_expr, input, env, budget)?;
            let mut out = Vec::new();
            for rhs in rhs_vals {
                let updated = update_path(
                    input.clone(),
                    path_expr,
                    input,
                    env,
                    budget,
                    &mut |cur, _| {
                        let next = match op {
                            AssignOp::Add => jq_add(&cur, &rhs)?,
                            AssignOp::Sub => jq_sub(&cur, &rhs)?,
                            AssignOp::Mul => jq_mul(&cur, &rhs)?,
                            AssignOp::Div => jq_div(&cur, &rhs)?,
                            AssignOp::Mod => jq_mod(&cur, &rhs)?,
                            AssignOp::Alt => {
                                if is_truthy(&cur) {
                                    cur
                                } else {
                                    rhs.clone()
                                }
                            }
                            AssignOp::Set | AssignOp::Update => unreachable!(),
                        };
                        Ok(Some(next))
                    },
                )?;
                if let Some(v) = updated {
                    push_bounded(&mut out, v)?;
                }
            }
            Ok(out)
        }
    }
}

type PathTransform<'a> = &'a mut dyn FnMut(Value, &mut EvalBudget) -> Result<Option<Value>, String>;

fn update_path(
    current: Value,
    path_expr: &Expr,
    root: &Value,
    env: &Env,
    budget: &mut EvalBudget,
    transform: PathTransform<'_>,
) -> Result<Option<Value>, String> {
    budget.tick()?;
    budget.enter()?;
    let res = update_path_inner(current, path_expr, root, env, budget, transform);
    budget.leave();
    res
}

fn update_path_inner(
    current: Value,
    path_expr: &Expr,
    root: &Value,
    env: &Env,
    budget: &mut EvalBudget,
    transform: PathTransform<'_>,
) -> Result<Option<Value>, String> {
    match path_expr {
        Expr::Identity => transform(current, budget),
        Expr::Optional(inner) => {
            match update_path(current.clone(), inner, root, env, budget, transform) {
                Ok(v) => Ok(v),
                Err(_) => Ok(Some(current)),
            }
        }
        Expr::Comma(lhs, rhs) => {
            let after_lhs = match update_path(current, lhs, root, env, budget, transform)? {
                Some(v) => v,
                None => return Ok(None),
            };
            update_path(after_lhs, rhs, root, env, budget, transform)
        }
        Expr::Pipe(lhs, rhs) => update_path(current, lhs, root, env, budget, &mut |sub, b| {
            update_path(sub, rhs, root, env, b, transform)
        }),
        Expr::Call { name, args } if name == "select" && args.len() == 1 => {
            let cond = eval(&args[0], &current, env, budget)?
                .into_iter()
                .next()
                .is_some_and(|v| is_truthy(&v));
            if cond {
                transform(current, budget)
            } else {
                Ok(Some(current))
            }
        }
        Expr::Field {
            target,
            name,
            optional,
        } => update_path(
            current,
            target,
            root,
            env,
            budget,
            &mut |sub, b| match sub {
                Value::Object(mut map) => {
                    let existing = map.get(name).cloned().unwrap_or(Value::Null);
                    match transform(existing, b)? {
                        Some(v) => {
                            map.insert(name.clone(), v);
                        }
                        None => {
                            map.remove(name);
                        }
                    }
                    Ok(Some(Value::Object(map)))
                }
                Value::Null => match transform(Value::Null, b)? {
                    Some(v) => {
                        let mut map = Map::new();
                        map.insert(name.clone(), v);
                        Ok(Some(Value::Object(map)))
                    }
                    None => Ok(Some(Value::Null)),
                },
                other if *optional => Ok(Some(other)),
                other => Err(format!(
                    "cannot update field {name:?} on {}",
                    jq_type_name(&other)
                )),
            },
        ),
        Expr::Index {
            target,
            index,
            optional,
        } => {
            let indices = eval(index, root, env, budget)?;
            update_path(current, target, root, env, budget, &mut |mut sub, b| {
                for idx in &indices {
                    match (&mut sub, idx) {
                        (Value::Object(map), Value::String(k)) => {
                            let existing = map.get(k).cloned().unwrap_or(Value::Null);
                            match transform(existing, b)? {
                                Some(v) => {
                                    map.insert(k.clone(), v);
                                }
                                None => {
                                    map.remove(k);
                                }
                            }
                        }
                        (Value::Null, Value::String(k)) => {
                            if let Some(v) = transform(Value::Null, b)? {
                                let mut map = Map::new();
                                map.insert(k.clone(), v);
                                sub = Value::Object(map);
                            }
                        }
                        (Value::Array(arr), Value::Number(n)) => {
                            if let Some(i) = n.as_i64()
                                && let Some(pos) = resolve_array_index(arr.len(), i)
                            {
                                let existing = arr[pos].clone();
                                match transform(existing, b)? {
                                    Some(v) => arr[pos] = v,
                                    None => {
                                        arr.remove(pos);
                                    }
                                }
                            } else if let Some(i) = n.as_i64()
                                && i >= 0
                                && let Some(v) = transform(Value::Null, b)?
                            {
                                let target_idx = i as usize;
                                if target_idx < MAX_STREAM_OUTPUTS {
                                    if arr.len() <= target_idx {
                                        arr.resize(target_idx + 1, Value::Null);
                                    }
                                    arr[target_idx] = v;
                                }
                            }
                        }
                        _ if *optional => {}
                        (other, _) => {
                            return Err(format!(
                                "cannot update index {} on {}",
                                jq_type_name(idx),
                                jq_type_name(other)
                            ));
                        }
                    }
                }
                Ok(Some(sub))
            })
        }
        Expr::Iterate { target, optional } => update_path(
            current,
            target,
            root,
            env,
            budget,
            &mut |sub, b| match sub {
                Value::Array(items) => {
                    let mut out = Vec::with_capacity(items.len());
                    for item in items {
                        if let Some(v) = transform(item, b)? {
                            out.push(v);
                        }
                    }
                    Ok(Some(Value::Array(out)))
                }
                Value::Object(map) => {
                    let mut out = Map::with_capacity(map.len());
                    for (k, v) in map {
                        if let Some(nv) = transform(v, b)? {
                            out.insert(k, nv);
                        }
                    }
                    Ok(Some(Value::Object(out)))
                }
                other if *optional => Ok(Some(other)),
                other => Err(format!("cannot iterate-update {}", jq_type_name(&other))),
            },
        ),
        _ => Err("unsupported path expression on left-hand side of assignment".to_owned()),
    }
}

// ---------------------------------------------------------------------------
// Builtins & user-defined functions
// ---------------------------------------------------------------------------

fn eval_call(
    name: &str,
    args: &[Expr],
    input: &Value,
    env: &Env,
    budget: &mut EvalBudget,
) -> Result<Vec<Value>, String> {
    // Filter parameter reference inside a user `def f(x): ...`.
    if args.is_empty()
        && let Some(bound) = env.filter_args.get(name)
    {
        return eval(bound, input, env, budget);
    }
    // User-defined function (`def`).
    if let Some(def) = env.defs.get(&(name.to_owned(), args.len())).cloned() {
        let mut child = env.clone();
        for (pname, arg_expr) in def.params.iter().zip(args.iter()) {
            child
                .filter_args
                .insert(pname.clone(), Arc::new(arg_expr.clone()));
        }
        return eval(&def.body, input, &child, budget);
    }

    match (name, args.len()) {
        ("empty", 0) => Ok(Vec::new()),
        ("not", 0) => Ok(vec![Value::Bool(!is_truthy(input))]),
        ("type", 0) => Ok(vec![Value::String(jq_type_name(input).to_owned())]),
        ("length", 0) => eval_length(input),
        ("keys", 0) => eval_keys(input, true),
        ("keys_unsorted", 0) => eval_keys(input, false),
        ("values", 0) => Ok(if input.is_null() {
            Vec::new()
        } else {
            vec![input.clone()]
        }),
        ("arrays", 0) => Ok(if input.is_array() {
            vec![input.clone()]
        } else {
            Vec::new()
        }),
        ("objects", 0) => Ok(if input.is_object() {
            vec![input.clone()]
        } else {
            Vec::new()
        }),
        ("iterables", 0) => Ok(if input.is_array() || input.is_object() {
            vec![input.clone()]
        } else {
            Vec::new()
        }),
        ("booleans", 0) => Ok(if input.is_boolean() {
            vec![input.clone()]
        } else {
            Vec::new()
        }),
        ("numbers", 0) => Ok(if input.is_number() {
            vec![input.clone()]
        } else {
            Vec::new()
        }),
        ("strings", 0) => Ok(if input.is_string() {
            vec![input.clone()]
        } else {
            Vec::new()
        }),
        ("nulls", 0) => Ok(if input.is_null() {
            vec![input.clone()]
        } else {
            Vec::new()
        }),
        ("scalars", 0) => Ok(if !input.is_array() && !input.is_object() {
            vec![input.clone()]
        } else {
            Vec::new()
        }),
        ("tostring", 0) => Ok(vec![Value::String(match input {
            Value::String(s) => s.clone(),
            other => serde_json::to_string(other).unwrap_or_default(),
        })]),
        ("tonumber", 0) => match input {
            Value::Number(_) => Ok(vec![input.clone()]),
            Value::String(s) => {
                let trimmed = s.trim();
                if let Ok(i) = trimmed.parse::<i64>() {
                    Ok(vec![Value::Number(Number::from(i))])
                } else if let Ok(f) = trimmed.parse::<f64>()
                    && let Some(n) = Number::from_f64(f)
                {
                    Ok(vec![Value::Number(n)])
                } else {
                    Err(format!("cannot convert string {s:?} to number"))
                }
            }
            other => Err(format!("cannot convert {} to number", jq_type_name(other))),
        },
        ("fromjson", 0) => match input {
            Value::String(s) => serde_json::from_str(s)
                .map(|v| vec![v])
                .map_err(|e| format!("fromjson failed: {e}")),
            other => Err(format!(
                "fromjson requires string, got {}",
                jq_type_name(other)
            )),
        },
        ("tojson", 0) => serde_json::to_string(input)
            .map(|s| vec![Value::String(s)])
            .map_err(|e| format!("tojson failed: {e}")),
        ("ascii_downcase", 0) => match input {
            Value::String(s) => Ok(vec![Value::String(s.to_ascii_lowercase())]),
            other => Err(format!(
                "ascii_downcase requires string, got {}",
                jq_type_name(other)
            )),
        },
        ("ascii_upcase", 0) => match input {
            Value::String(s) => Ok(vec![Value::String(s.to_ascii_uppercase())]),
            other => Err(format!(
                "ascii_upcase requires string, got {}",
                jq_type_name(other)
            )),
        },
        ("to_entries", 0) => eval_to_entries(input),
        ("from_entries", 0) => eval_from_entries(input),
        ("with_entries", 1) => {
            let entries = eval_to_entries(input)?;
            let mut out = Vec::new();
            for entry_arr in entries {
                let Value::Array(items) = entry_arr else {
                    continue;
                };
                let mut mapped = Vec::new();
                for item in items {
                    for mv in eval(&args[0], &item, env, budget)? {
                        push_bounded(&mut mapped, mv)?;
                    }
                }
                for obj in eval_from_entries(&Value::Array(mapped))? {
                    push_bounded(&mut out, obj)?;
                }
            }
            Ok(out)
        }
        ("select", 1) => {
            let mut out = Vec::new();
            for c in eval(&args[0], input, env, budget)? {
                if is_truthy(&c) {
                    push_bounded(&mut out, input.clone())?;
                }
            }
            Ok(out)
        }
        ("map", 1) => match input {
            Value::Array(items) => {
                let mut mapped = Vec::new();
                for item in items {
                    for v in eval(&args[0], item, env, budget)? {
                        push_bounded(&mut mapped, v)?;
                    }
                }
                Ok(vec![Value::Array(mapped)])
            }
            Value::Object(map) => {
                let mut mapped = Vec::new();
                for (_, item) in map {
                    for v in eval(&args[0], item, env, budget)? {
                        push_bounded(&mut mapped, v)?;
                    }
                }
                Ok(vec![Value::Array(mapped)])
            }
            other => Err(format!(
                "cannot iterate over {} in map",
                jq_type_name(other)
            )),
        },
        ("map_values", 1) => match input {
            Value::Object(map) => {
                let mut out = Map::with_capacity(map.len());
                for (k, v) in map {
                    if let Some(nv) = eval(&args[0], v, env, budget)?.into_iter().next() {
                        out.insert(k.clone(), nv);
                    }
                }
                Ok(vec![Value::Object(out)])
            }
            Value::Array(items) => {
                let mut out = Vec::with_capacity(items.len());
                for item in items {
                    if let Some(nv) = eval(&args[0], item, env, budget)?.into_iter().next() {
                        out.push(nv);
                    }
                }
                Ok(vec![Value::Array(out)])
            }
            other => Err(format!("cannot map_values over {}", jq_type_name(other))),
        },
        ("has", 1) => {
            let keys = eval(&args[0], input, env, budget)?;
            let mut out = Vec::with_capacity(keys.len());
            for k in keys {
                let present = match (input, &k) {
                    (Value::Object(map), Value::String(name)) => map.contains_key(name),
                    (Value::Array(arr), Value::Number(n)) => n
                        .as_i64()
                        .is_some_and(|i| i >= 0 && (i as usize) < arr.len()),
                    (Value::Null, _) => false,
                    _ => return Err(format!("has() not supported for {}", jq_type_name(input))),
                };
                out.push(Value::Bool(present));
            }
            Ok(out)
        }
        ("in", 1) => {
            let objs = eval(&args[0], input, env, budget)?;
            let mut out = Vec::with_capacity(objs.len());
            for obj in objs {
                let present = match (&obj, input) {
                    (Value::Object(map), Value::String(name)) => map.contains_key(name),
                    (Value::Array(arr), Value::Number(n)) => n
                        .as_i64()
                        .is_some_and(|i| i >= 0 && (i as usize) < arr.len()),
                    _ => false,
                };
                out.push(Value::Bool(present));
            }
            Ok(out)
        }
        ("IN", 1) => {
            let candidates = eval(&args[0], input, env, budget)?;
            Ok(vec![Value::Bool(
                candidates.iter().any(|cand| jq_eq(input, cand)),
            )])
        }
        ("IN", 2) => {
            let sources = eval(&args[0], input, env, budget)?;
            let candidates = eval(&args[1], input, env, budget)?;
            let found = sources
                .iter()
                .any(|s| candidates.iter().any(|c| jq_eq(s, c)));
            Ok(vec![Value::Bool(found)])
        }
        ("contains", 1) => {
            let targets = eval(&args[0], input, env, budget)?;
            let mut out = Vec::with_capacity(targets.len());
            for t in targets {
                out.push(Value::Bool(jq_contains(input, &t, 0)?));
            }
            Ok(out)
        }
        ("startswith", 1) => eval_str_pred(input, &args[0], env, budget, |s, p| s.starts_with(p)),
        ("endswith", 1) => eval_str_pred(input, &args[0], env, budget, |s, p| s.ends_with(p)),
        ("ltrimstr", 1) => {
            let prefixes = eval(&args[0], input, env, budget)?;
            let mut out = Vec::with_capacity(prefixes.len());
            for p in prefixes {
                match (input, p) {
                    (Value::String(s), Value::String(pre)) => {
                        out.push(Value::String(s.strip_prefix(&pre).unwrap_or(s).to_owned()));
                    }
                    _ => out.push(input.clone()),
                }
            }
            Ok(out)
        }
        ("rtrimstr", 1) => {
            let suffixes = eval(&args[0], input, env, budget)?;
            let mut out = Vec::with_capacity(suffixes.len());
            for p in suffixes {
                match (input, p) {
                    (Value::String(s), Value::String(suf)) => {
                        out.push(Value::String(s.strip_suffix(&suf).unwrap_or(s).to_owned()));
                    }
                    _ => out.push(input.clone()),
                }
            }
            Ok(out)
        }
        ("split", 1) => {
            let Value::String(s) = input else {
                return Err(format!(
                    "split requires string, got {}",
                    jq_type_name(input)
                ));
            };
            let seps = eval(&args[0], input, env, budget)?;
            let mut out = Vec::with_capacity(seps.len());
            for sep in seps {
                let Value::String(sep_str) = sep else {
                    return Err("split separator must be string".to_owned());
                };
                out.push(Value::Array(
                    s.split(sep_str.as_str())
                        .map(|p| Value::String(p.to_owned()))
                        .collect(),
                ));
            }
            Ok(out)
        }
        ("join", 1) => {
            let Value::Array(items) = input else {
                return Err(format!("join requires array, got {}", jq_type_name(input)));
            };
            let seps = eval(&args[0], input, env, budget)?;
            let mut out = Vec::with_capacity(seps.len());
            for sep in seps {
                let Value::String(sep_str) = sep else {
                    return Err("join separator must be string".to_owned());
                };
                let parts: Vec<String> = items
                    .iter()
                    .map(|v| match v {
                        Value::Null => String::new(),
                        Value::String(s) => s.clone(),
                        Value::Bool(b) => b.to_string(),
                        Value::Number(n) => n.to_string(),
                        other => serde_json::to_string(other).unwrap_or_default(),
                    })
                    .collect();
                out.push(Value::String(parts.join(&sep_str)));
            }
            Ok(out)
        }
        ("del", 1) => {
            let updated = update_path(input.clone(), &args[0], input, env, budget, &mut |_, _| {
                Ok(None)
            })?;
            Ok(vec![updated.unwrap_or(Value::Null)])
        }
        ("getpath", 1) => {
            let paths = eval(&args[0], input, env, budget)?;
            let mut out = Vec::with_capacity(paths.len());
            for path in paths {
                let Value::Array(segments) = path else {
                    return Err("getpath requires an array of path segments".to_owned());
                };
                out.push(get_path(input, &segments)?);
            }
            Ok(out)
        }
        ("setpath", 2) => {
            let paths = eval(&args[0], input, env, budget)?;
            let vals = eval(&args[1], input, env, budget)?;
            let mut out = Vec::new();
            for path in &paths {
                let Value::Array(segments) = path else {
                    return Err("setpath requires an array of path segments".to_owned());
                };
                for val in &vals {
                    let mut cloned = input.clone();
                    set_path(&mut cloned, segments, val.clone(), 0)?;
                    push_bounded(&mut out, cloned)?;
                }
            }
            Ok(out)
        }
        ("delpaths", 1) => {
            let path_lists = eval(&args[0], input, env, budget)?;
            let mut out = Vec::with_capacity(path_lists.len());
            for pl in path_lists {
                let Value::Array(paths) = pl else {
                    return Err("delpaths requires an array of paths".to_owned());
                };
                let mut cloned = input.clone();
                del_paths(&mut cloned, &paths)?;
                out.push(cloned);
            }
            Ok(out)
        }
        ("walk", 1) => {
            let walked = eval_walk(input, &args[0], env, budget)?;
            Ok(walked)
        }
        ("test", 1) => eval_regex_test(input, &args[0], None, env, budget),
        ("test", 2) => eval_regex_test(input, &args[0], Some(&args[1]), env, budget),
        ("sub", 2) => eval_regex_sub(input, &args[0], &args[1], None, false, env, budget),
        ("sub", 3) => eval_regex_sub(
            input,
            &args[0],
            &args[1],
            Some(&args[2]),
            false,
            env,
            budget,
        ),
        ("gsub", 2) => eval_regex_sub(input, &args[0], &args[1], None, true, env, budget),
        ("gsub", 3) => eval_regex_sub(input, &args[0], &args[1], Some(&args[2]), true, env, budget),
        ("any", 0) => match input {
            Value::Array(items) => Ok(vec![Value::Bool(items.iter().any(is_truthy))]),
            other => Err(format!("any requires array, got {}", jq_type_name(other))),
        },
        ("any", 1) => match input {
            Value::Array(items) => {
                for item in items {
                    if eval(&args[0], item, env, budget)?.iter().any(is_truthy) {
                        return Ok(vec![Value::Bool(true)]);
                    }
                }
                Ok(vec![Value::Bool(false)])
            }
            other => Err(format!("any/1 requires array, got {}", jq_type_name(other))),
        },
        ("any", 2) => {
            for item in eval(&args[0], input, env, budget)? {
                if eval(&args[1], &item, env, budget)?.iter().any(is_truthy) {
                    return Ok(vec![Value::Bool(true)]);
                }
            }
            Ok(vec![Value::Bool(false)])
        }
        ("all", 0) => match input {
            Value::Array(items) => Ok(vec![Value::Bool(items.iter().all(is_truthy))]),
            other => Err(format!("all requires array, got {}", jq_type_name(other))),
        },
        ("all", 1) => match input {
            Value::Array(items) => {
                for item in items {
                    let vals = eval(&args[0], item, env, budget)?;
                    if vals.is_empty() || !vals.iter().all(is_truthy) {
                        return Ok(vec![Value::Bool(false)]);
                    }
                }
                Ok(vec![Value::Bool(true)])
            }
            other => Err(format!("all/1 requires array, got {}", jq_type_name(other))),
        },
        ("all", 2) => {
            for item in eval(&args[0], input, env, budget)? {
                let vals = eval(&args[1], &item, env, budget)?;
                if vals.is_empty() || !vals.iter().all(is_truthy) {
                    return Ok(vec![Value::Bool(false)]);
                }
            }
            Ok(vec![Value::Bool(true)])
        }
        ("add", 0) => match input {
            Value::Array(items) => {
                let mut acc = Value::Null;
                for item in items {
                    acc = jq_add(&acc, item)?;
                }
                Ok(vec![acc])
            }
            other => Err(format!("add requires array, got {}", jq_type_name(other))),
        },
        ("reverse", 0) => match input {
            Value::Array(items) => {
                let mut rev = items.clone();
                rev.reverse();
                Ok(vec![Value::Array(rev)])
            }
            other => Err(format!(
                "reverse requires array, got {}",
                jq_type_name(other)
            )),
        },
        ("sort", 0) => match input {
            Value::Array(items) => {
                let mut sorted = items.clone();
                sorted.sort_by(jq_cmp);
                Ok(vec![Value::Array(sorted)])
            }
            other => Err(format!("sort requires array, got {}", jq_type_name(other))),
        },
        ("unique", 0) => match input {
            Value::Array(items) => {
                let mut sorted = items.clone();
                sorted.sort_by(jq_cmp);
                sorted.dedup_by(|a, b| jq_eq(a, b));
                Ok(vec![Value::Array(sorted)])
            }
            other => Err(format!(
                "unique requires array, got {}",
                jq_type_name(other)
            )),
        },
        ("flatten", 0) => match input {
            Value::Array(items) => {
                let mut out = Vec::new();
                flatten_array(items, None, &mut out, budget)?;
                Ok(vec![Value::Array(out)])
            }
            other => Err(format!(
                "flatten requires array, got {}",
                jq_type_name(other)
            )),
        },
        ("flatten", 1) => match input {
            Value::Array(items) => {
                let depths = eval(&args[0], input, env, budget)?;
                let mut out = Vec::new();
                for d in depths {
                    let depth = d
                        .as_i64()
                        .ok_or_else(|| "flatten depth must be integer".to_owned())?;
                    if depth < 0 {
                        return Err("flatten depth must not be negative".to_owned());
                    }
                    let mut flat = Vec::new();
                    flatten_array(items, Some(depth as usize), &mut flat, budget)?;
                    out.push(Value::Array(flat));
                }
                Ok(out)
            }
            other => Err(format!(
                "flatten requires array, got {}",
                jq_type_name(other)
            )),
        },
        ("first", 0) => match input {
            Value::Array(items) => Ok(vec![items.first().cloned().unwrap_or(Value::Null)]),
            other => Err(format!("first requires array, got {}", jq_type_name(other))),
        },
        ("first", 1) => Ok(eval(&args[0], input, env, budget)?
            .into_iter()
            .next()
            .into_iter()
            .collect()),
        ("last", 0) => match input {
            Value::Array(items) => Ok(vec![items.last().cloned().unwrap_or(Value::Null)]),
            other => Err(format!("last requires array, got {}", jq_type_name(other))),
        },
        ("last", 1) => Ok(eval(&args[0], input, env, budget)?
            .into_iter()
            .last()
            .into_iter()
            .collect()),
        ("error", 0) => Err(match input {
            Value::String(s) => s.clone(),
            other => serde_json::to_string(other).unwrap_or_default(),
        }),
        ("error", 1) => {
            let msg = eval(&args[0], input, env, budget)?
                .into_iter()
                .next()
                .map(|v| match v {
                    Value::String(s) => s,
                    other => serde_json::to_string(&other).unwrap_or_default(),
                })
                .unwrap_or_default();
            Err(msg)
        }
        ("floor", 0) => eval_num_fn(input, f64::floor),
        ("ceil", 0) => eval_num_fn(input, f64::ceil),
        ("round", 0) => eval_num_fn(input, f64::round),
        ("fabs", 0) => eval_num_fn(input, f64::abs),
        _ => Err(format!("unsupported jq function {name}/{}", args.len())),
    }
}

fn eval_length(input: &Value) -> Result<Vec<Value>, String> {
    let val = match input {
        Value::Null => Value::Number(Number::from(0)),
        Value::String(s) => Value::Number(Number::from(s.chars().count())),
        Value::Array(a) => Value::Number(Number::from(a.len())),
        Value::Object(o) => Value::Number(Number::from(o.len())),
        Value::Number(n) => {
            let abs = n.as_f64().unwrap_or(0.0).abs();
            Value::Number(Number::from_f64(abs).unwrap_or_else(|| Number::from(0)))
        }
        Value::Bool(_) => return Err("boolean has no length".to_owned()),
    };
    Ok(vec![val])
}

fn eval_keys(input: &Value, sorted: bool) -> Result<Vec<Value>, String> {
    match input {
        Value::Object(map) => {
            let mut ks: Vec<String> = map.keys().cloned().collect();
            if sorted {
                ks.sort();
            }
            Ok(vec![Value::Array(
                ks.into_iter().map(Value::String).collect(),
            )])
        }
        Value::Array(arr) => Ok(vec![Value::Array(
            (0..arr.len())
                .map(|i| Value::Number(Number::from(i)))
                .collect(),
        )]),
        other => Err(format!("{} has no keys", jq_type_name(other))),
    }
}

fn eval_to_entries(input: &Value) -> Result<Vec<Value>, String> {
    match input {
        Value::Object(map) => {
            let items: Vec<Value> = map
                .iter()
                .map(|(k, v)| {
                    let mut entry = Map::new();
                    entry.insert("key".to_owned(), Value::String(k.clone()));
                    entry.insert("value".to_owned(), v.clone());
                    Value::Object(entry)
                })
                .collect();
            Ok(vec![Value::Array(items)])
        }
        Value::Array(arr) => {
            let items: Vec<Value> = arr
                .iter()
                .enumerate()
                .map(|(i, v)| {
                    let mut entry = Map::new();
                    entry.insert("key".to_owned(), Value::Number(Number::from(i)));
                    entry.insert("value".to_owned(), v.clone());
                    Value::Object(entry)
                })
                .collect();
            Ok(vec![Value::Array(items)])
        }
        other => Err(format!(
            "to_entries requires object or array, got {}",
            jq_type_name(other)
        )),
    }
}

fn eval_from_entries(input: &Value) -> Result<Vec<Value>, String> {
    let Value::Array(items) = input else {
        return Err(format!(
            "from_entries requires array, got {}",
            jq_type_name(input)
        ));
    };
    let mut map = Map::with_capacity(items.len());
    for item in items {
        let Value::Object(obj) = item else {
            return Err("from_entries elements must be objects".to_owned());
        };
        let key_val = obj
            .get("key")
            .or_else(|| obj.get("Key"))
            .or_else(|| obj.get("name"))
            .or_else(|| obj.get("Name"))
            .ok_or_else(|| "from_entries element missing key".to_owned())?;
        let key = match key_val {
            Value::String(s) => s.clone(),
            Value::Number(n) => n.to_string(),
            other => {
                return Err(format!(
                    "from_entries key must be string, got {}",
                    jq_type_name(other)
                ));
            }
        };
        let val = obj
            .get("value")
            .or_else(|| obj.get("Value"))
            .cloned()
            .unwrap_or(Value::Null);
        map.insert(key, val);
    }
    Ok(vec![Value::Object(map)])
}

fn eval_str_pred(
    input: &Value,
    arg: &Expr,
    env: &Env,
    budget: &mut EvalBudget,
    pred: impl Fn(&str, &str) -> bool,
) -> Result<Vec<Value>, String> {
    let Value::String(s) = input else {
        return Err(format!("expected string, got {}", jq_type_name(input)));
    };
    let pats = eval(arg, input, env, budget)?;
    let mut out = Vec::with_capacity(pats.len());
    for p in pats {
        let Value::String(pat) = p else {
            return Err(format!(
                "expected string argument, got {}",
                jq_type_name(&p)
            ));
        };
        out.push(Value::Bool(pred(s, &pat)));
    }
    Ok(out)
}

fn jq_contains(a: &Value, b: &Value, depth: usize) -> Result<bool, String> {
    if depth > MAX_EVAL_DEPTH {
        return Err("contains recursion limit exceeded".to_owned());
    }
    match (a, b) {
        (Value::String(sa), Value::String(sb)) => Ok(sa.contains(sb.as_str())),
        (Value::Array(aa), Value::Array(ab)) => {
            for item_b in ab {
                let mut matched = false;
                for item_a in aa {
                    if jq_contains(item_a, item_b, depth + 1)? {
                        matched = true;
                        break;
                    }
                }
                if !matched {
                    return Ok(false);
                }
            }
            Ok(true)
        }
        (Value::Object(oa), Value::Object(ob)) => {
            for (k, vb) in ob {
                let Some(va) = oa.get(k) else {
                    return Ok(false);
                };
                if !jq_contains(va, vb, depth + 1)? {
                    return Ok(false);
                }
            }
            Ok(true)
        }
        _ => Ok(jq_eq(a, b)),
    }
}

fn get_path(root: &Value, segments: &[Value]) -> Result<Value, String> {
    let mut cur = root;
    for seg in segments {
        match (cur, seg) {
            (Value::Object(map), Value::String(k)) => match map.get(k) {
                Some(v) => cur = v,
                None => return Ok(Value::Null),
            },
            (Value::Array(arr), Value::Number(n)) => {
                if let Some(i) = n.as_i64()
                    && let Some(pos) = resolve_array_index(arr.len(), i)
                {
                    cur = &arr[pos];
                } else {
                    return Ok(Value::Null);
                }
            }
            (Value::Null, _) => return Ok(Value::Null),
            _ => {
                return Err(format!(
                    "cannot index {} with {}",
                    jq_type_name(cur),
                    jq_type_name(seg)
                ));
            }
        }
    }
    Ok(cur.clone())
}

fn set_path(root: &mut Value, segments: &[Value], val: Value, depth: usize) -> Result<(), String> {
    if depth > MAX_EVAL_DEPTH {
        return Err("setpath recursion limit exceeded".to_owned());
    }
    let Some((first, rest)) = segments.split_first() else {
        *root = val;
        return Ok(());
    };
    match first {
        Value::String(k) => {
            if root.is_null() {
                *root = Value::Object(Map::new());
            }
            let Value::Object(map) = root else {
                return Err(format!(
                    "cannot setpath string key on {}",
                    jq_type_name(root)
                ));
            };
            let slot = map.entry(k.clone()).or_insert(Value::Null);
            set_path(slot, rest, val, depth + 1)
        }
        Value::Number(n) => {
            let Some(i) = n.as_i64() else {
                return Err("setpath index must be integer".to_owned());
            };
            if root.is_null() {
                *root = Value::Array(Vec::new());
            }
            let Value::Array(arr) = root else {
                return Err(format!(
                    "cannot setpath array index on {}",
                    jq_type_name(root)
                ));
            };
            let pos = if i < 0 {
                resolve_array_index(arr.len(), i)
                    .ok_or_else(|| format!("negative index {i} out of bounds"))?
            } else {
                let u = i as usize;
                if u >= MAX_STREAM_OUTPUTS {
                    return Err("setpath array index exceeds limit".to_owned());
                }
                if arr.len() <= u {
                    arr.resize(u + 1, Value::Null);
                }
                u
            };
            set_path(&mut arr[pos], rest, val, depth + 1)
        }
        other => Err(format!(
            "invalid setpath segment type {}",
            jq_type_name(other)
        )),
    }
}

fn del_paths(root: &mut Value, paths: &[Value]) -> Result<(), String> {
    // Sort paths in reverse lexicographical order so higher array indices are
    // removed before lower ones without shifting remaining sibling indices.
    let mut normalized: Vec<Vec<Value>> = Vec::with_capacity(paths.len());
    for p in paths {
        let Value::Array(segs) = p else {
            return Err("delpaths elements must be arrays".to_owned());
        };
        normalized.push(segs.clone());
    }
    normalized.sort_by(|a, b| {
        for (sa, sb) in a.iter().zip(b.iter()) {
            let ord = jq_cmp(sb, sa);
            if ord != std::cmp::Ordering::Equal {
                return ord;
            }
        }
        b.len().cmp(&a.len())
    });
    for segs in &normalized {
        if segs.is_empty() {
            *root = Value::Null;
            continue;
        }
        del_single_path(root, segs, 0)?;
    }
    Ok(())
}

fn del_single_path(cur: &mut Value, segs: &[Value], depth: usize) -> Result<(), String> {
    if depth > MAX_EVAL_DEPTH {
        return Err("delpaths recursion limit exceeded".to_owned());
    }
    let Some((first, rest)) = segs.split_first() else {
        return Ok(());
    };
    if rest.is_empty() {
        match (cur, first) {
            (Value::Object(map), Value::String(k)) => {
                map.remove(k);
            }
            (Value::Array(arr), Value::Number(n)) => {
                if let Some(i) = n.as_i64()
                    && let Some(pos) = resolve_array_index(arr.len(), i)
                {
                    arr.remove(pos);
                }
            }
            _ => {}
        }
        return Ok(());
    }
    match (cur, first) {
        (Value::Object(map), Value::String(k)) => {
            if let Some(child) = map.get_mut(k) {
                del_single_path(child, rest, depth + 1)?;
            }
        }
        (Value::Array(arr), Value::Number(n)) => {
            if let Some(i) = n.as_i64()
                && let Some(pos) = resolve_array_index(arr.len(), i)
            {
                del_single_path(&mut arr[pos], rest, depth + 1)?;
            }
        }
        _ => {}
    }
    Ok(())
}

fn eval_walk(
    input: &Value,
    f: &Expr,
    env: &Env,
    budget: &mut EvalBudget,
) -> Result<Vec<Value>, String> {
    budget.tick()?;
    budget.enter()?;
    let transformed = match input {
        Value::Array(items) => {
            let mut next = Vec::with_capacity(items.len());
            for item in items {
                for v in eval_walk(item, f, env, budget)? {
                    push_bounded(&mut next, v)?;
                }
            }
            Value::Array(next)
        }
        Value::Object(map) => {
            let mut next = Map::with_capacity(map.len());
            for (k, v) in map {
                if let Some(nv) = eval_walk(v, f, env, budget)?.into_iter().next() {
                    next.insert(k.clone(), nv);
                }
            }
            Value::Object(next)
        }
        other => other.clone(),
    };
    let result = eval(f, &transformed, env, budget);
    budget.leave();
    result
}

fn compile_jq_regex(pattern: &str, flags: Option<&str>) -> Result<CompiledRegex, String> {
    let mut inline_flags = String::new();
    if let Some(fl) = flags {
        for ch in fl.chars() {
            match ch {
                'i' | 'm' | 's' | 'x' => {
                    if !inline_flags.contains(ch) {
                        inline_flags.push(ch);
                    }
                }
                'g' | 'n' | 'p' | 'l' => {}
                other => return Err(format!("unsupported jq regex flag {other:?}")),
            }
        }
    }
    let full = if inline_flags.is_empty() {
        pattern.to_owned()
    } else {
        format!("(?{inline_flags}){pattern}")
    };
    CompiledRegex::compile(&full).map_err(|e| e.to_string())
}

fn eval_regex_test(
    input: &Value,
    pat_expr: &Expr,
    flags_expr: Option<&Expr>,
    env: &Env,
    budget: &mut EvalBudget,
) -> Result<Vec<Value>, String> {
    let Value::String(text) = input else {
        return Err(format!("test requires string, got {}", jq_type_name(input)));
    };
    let pats = eval(pat_expr, input, env, budget)?;
    let flags = match flags_expr {
        Some(fe) => eval(fe, input, env, budget)?,
        None => vec![Value::Null],
    };
    let mut out = Vec::new();
    for p in &pats {
        let Value::String(pat_str) = p else {
            return Err("test pattern must be string".to_owned());
        };
        for fl in &flags {
            let fl_opt = match fl {
                Value::Null => None,
                Value::String(s) => Some(s.as_str()),
                _ => return Err("test flags must be string".to_owned()),
            };
            let re = compile_jq_regex(pat_str, fl_opt)?;
            push_bounded(&mut out, Value::Bool(re.is_match(text)))?;
        }
    }
    Ok(out)
}

fn eval_regex_sub(
    input: &Value,
    pat_expr: &Expr,
    rep_expr: &Expr,
    flags_expr: Option<&Expr>,
    global: bool,
    env: &Env,
    budget: &mut EvalBudget,
) -> Result<Vec<Value>, String> {
    let Value::String(text) = input else {
        return Err(format!(
            "sub/gsub requires string, got {}",
            jq_type_name(input)
        ));
    };
    let pats = eval(pat_expr, input, env, budget)?;
    let reps = eval(rep_expr, input, env, budget)?;
    let flags = match flags_expr {
        Some(fe) => eval(fe, input, env, budget)?,
        None => vec![Value::Null],
    };
    let mut out = Vec::new();
    for p in &pats {
        let Value::String(pat_str) = p else {
            return Err("sub/gsub pattern must be string".to_owned());
        };
        for r in &reps {
            let Value::String(rep_str) = r else {
                return Err("sub/gsub replacement must be string".to_owned());
            };
            for fl in &flags {
                let fl_opt = match fl {
                    Value::Null => None,
                    Value::String(s) => Some(s.as_str()),
                    _ => return Err("sub/gsub flags must be string".to_owned()),
                };
                let is_global = global || fl_opt.is_some_and(|s| s.contains('g'));
                let re = compile_jq_regex(pat_str, fl_opt)?;
                let replaced = if is_global {
                    re.replace_all(text, rep_str)
                        .unwrap_or_else(|| text.clone())
                } else {
                    re.replace_first(text, rep_str)
                        .unwrap_or_else(|| text.clone())
                };
                push_bounded(&mut out, Value::String(replaced))?;
            }
        }
    }
    Ok(out)
}

fn flatten_array(
    items: &[Value],
    max_depth: Option<usize>,
    out: &mut Vec<Value>,
    budget: &mut EvalBudget,
) -> Result<(), String> {
    budget.tick()?;
    for item in items {
        if let Value::Array(sub) = item
            && max_depth != Some(0)
        {
            flatten_array(sub, max_depth.map(|d| d - 1), out, budget)?;
        } else {
            push_bounded(out, item.clone())?;
        }
    }
    Ok(())
}

fn eval_num_fn(input: &Value, f: fn(f64) -> f64) -> Result<Vec<Value>, String> {
    let Value::Number(n) = input else {
        return Err(format!("expected number, got {}", jq_type_name(input)));
    };
    let val = f(n.as_f64().unwrap_or(0.0));
    let num = Number::from_f64(val).ok_or_else(|| "non-finite result".to_owned())?;
    Ok(vec![Value::Number(num)])
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::CompiledJq;

    #[test]
    fn evaluates_shadowstore_ctrip_and_amap_filters() {
        let ctrip = CompiledJq::compile(
            r#".seats[]?.ads |= (. // [] | map(select((.impType|tonumber? // -1|IN((if true then 5 else -1 end),(if true then 2 else -1 end),(if true then 1 else -1 end)))|not)))"#,
        )
        .unwrap();
        let input = json!({
            "seats": [
                {"ads": [{"impType": "5", "id": 1}, {"impType": "9", "id": 2}, {"impType": 2, "id": 3}]}
            ]
        });
        assert_eq!(
            ctrip.eval_value(input).unwrap().unwrap(),
            json!({"seats": [{"ads": [{"impType": "9", "id": 2}]}]})
        );

        let amap = CompiledJq::compile(
            r#"if (.data.cardList|type)=="array" then .data.cardList|=map(select(.dataKey?|IN("MyOrderCard"))) else . end"#,
        )
        .unwrap();
        let out = amap
            .eval_value(
                json!({"data": {"cardList": [{"dataKey": "Ad"}, {"dataKey": "MyOrderCard"}]}}),
            )
            .unwrap()
            .unwrap();
        assert_eq!(
            out,
            json!({"data": {"cardList": [{"dataKey": "MyOrderCard"}]}})
        );
    }

    #[test]
    fn evaluates_pinduoduo_try_catch_delpaths_and_weibo_if_without_else() {
        let pdd = CompiledJq::compile(
            r#"(. as $original | try (delpaths([["result","dy_module","irregular_banner_dy"]])) catch $original)"#,
        )
        .unwrap();
        let out = pdd
            .eval_value(json!({"result": {"dy_module": {"irregular_banner_dy": 1, "keep": 2}}}))
            .unwrap()
            .unwrap();
        assert_eq!(out, json!({"result": {"dy_module": {"keep": 2}}}));

        let weibo = CompiledJq::compile(
            r#"del(.ad, .advertises, .trends) | if .statuses then .statuses |= map(select(((.promotion.type == "ad") or (.mblogtypename | IN("广告", "热推"))) | not)) end"#,
        )
        .unwrap();
        let out = weibo
            .eval_value(json!({
                "ad": [1],
                "statuses": [
                    {"id": 1, "promotion": {"type": "ad"}},
                    {"id": 2, "mblogtypename": "广告"},
                    {"id": 3, "mblogtypename": "normal"}
                ]
            }))
            .unwrap()
            .unwrap();
        assert_eq!(
            out,
            json!({"statuses": [{"id": 3, "mblogtypename": "normal"}]})
        );
    }

    #[test]
    fn evaluates_xiaohongshu_def_reduce_walk_with_entries_and_fromjson() {
        let ui_cfg = CompiledJq::compile(
            r#"def keep: ["a","b"]; def prune: reduce .[] as $x ({out: [], sep: false}; if ($x | IN(keep[])) then ((.out += (if .sep then ["sep"] else [] end) + [$x]) | .sep = false) elif $x == "sep" then .sep = ((.out|length) > 0) else . end) | .out; .body |= prune"#,
        )
        .unwrap();
        let out = ui_cfg
            .eval_value(json!({"body": ["sep", "x", "a", "sep", "y", "sep", "b", "sep"]}))
            .unwrap()
            .unwrap();
        assert_eq!(out, json!({"body": ["a", "sep", "b"]}));

        let walk_test = CompiledJq::compile(
            r#"walk(if type=="object" then with_entries(select(.key | test("^(pgy|ads)_comment$") | not)) else . end)"#,
        )
        .unwrap();
        let out = walk_test
            .eval_value(json!({"ok": 1, "nested": {"ads_comment": true, "keep": "yes"}}))
            .unwrap()
            .unwrap();
        assert_eq!(out, json!({"ok": 1, "nested": {"keep": "yes"}}));

        let nested_json = CompiledJq::compile(
            r#"if (.list|type)=="array" then .list |= map(if (.cfg|type)=="string" then .cfg |= (fromjson | del(.ad) | tojson) else . end) else . end"#,
        )
        .unwrap();
        let out = nested_json
            .eval_value(json!({"list": [{"cfg": "{\"ad\":1,\"ok\":2}"}]}))
            .unwrap()
            .unwrap();
        assert_eq!(out, json!({"list": [{"cfg": "{\"ok\":2}"}]}));
    }

    #[test]
    fn evaluates_comma_lhs_update_and_non_json_passthrough() {
        let cy = CompiledJq::compile(r#"(.a[]?, .b[]?) |= select(.name | test("^(A|C01)") | not)"#)
            .unwrap();
        let out = cy
            .eval_value(json!({"a": [{"name": "A1"}, {"name": "B1"}], "b": [{"name": "C01"}, {"name": "D"}]}))
            .unwrap()
            .unwrap();
        assert_eq!(out, json!({"a": [{"name": "B1"}], "b": [{"name": "D"}]}));
        assert_eq!(cy.rewrite_json_body("not json"), None);
    }
}
