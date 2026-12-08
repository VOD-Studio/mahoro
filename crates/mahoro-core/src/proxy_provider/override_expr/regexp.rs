//! Go regexp syntax for the expression language's test and sub functions.

use regex::Regex;
use regex_syntax::ast::{ErrorKind, parse::ParserBuilder};

use super::Result;

pub(super) fn compile(pattern: &str) -> Result<Regex> {
    let translated = translate(pattern)?;
    ParserBuilder::new()
        .octal(true)
        .build()
        .parse(&translated)
        .map_err(|error| {
            use ErrorKind::*;
            let span = error.span();
            let token = &translated[span.start.offset..span.end.offset];
            let (message, expression) = match error.kind() {
                ClassUnclosed => ("missing closing ]", &translated[span.start.offset..]),
                GroupUnclosed => ("missing closing )", pattern),
                GroupUnopened => ("unexpected )", pattern),
                ClassRangeInvalid | ClassRangeLiteral => ("invalid character class range", token),
                ClassEscapeInvalid
                | EscapeUnrecognized
                | EscapeHexEmpty
                | EscapeHexInvalid
                | EscapeHexInvalidDigit
                | UnsupportedBackreference
                | UnicodeClassInvalid => ("invalid escape sequence", token),
                EscapeUnexpectedEof if pattern.ends_with('\\') => {
                    ("trailing backslash at end of expression", "")
                }
                RepetitionCountInvalid => ("invalid repeat count", token),
                RepetitionMissing => ("missing argument to repetition operator", token),
                NestLimitExceeded(_) => ("expression nests too deeply", pattern),
                UnsupportedLookAround | FlagUnrecognized => {
                    ("invalid or unsupported Perl syntax", token)
                }
                _ => return format!("invalid regular expression: {error}"),
            };
            regex_error(message, expression)
        })?;
    regex::RegexBuilder::new(&translated)
        .octal(true)
        .build()
        .map_err(|error| format!("invalid regular expression: {error}"))
}

fn regex_error(message: &str, expression: &str) -> String {
    format!("invalid regular expression: error parsing regexp: {message}: `{expression}`")
}

fn translate(mut source: &str) -> Result<String> {
    let pattern = source;
    let mut output = String::with_capacity(source.len());
    let mut in_class = false;
    while let Some(ch) = source.chars().next() {
        let start = source;
        source = &source[ch.len_utf8()..];
        match ch {
            '\\' => {
                let Some(escape) = source.chars().next() else {
                    return Err(regex_error("trailing backslash at end of expression", ""));
                };
                source = &source[escape.len_utf8()..];
                match escape {
                    'w' => output.push_str("[A-Za-z0-9_]"),
                    'W' => output.push_str("[^A-Za-z0-9_]"),
                    'd' => output.push_str("[0-9]"),
                    'D' => output.push_str("[^0-9]"),
                    's' => output.push_str(r"[ \t\n\f\r]"),
                    'S' => output.push_str(r"[^ \t\n\f\r]"),
                    'b' | 'B' if !in_class => {
                        output.push_str(if escape == 'b' {
                            r"(?-u:\b)"
                        } else {
                            r"(?-u:\B)"
                        });
                    }
                    'Q' if !in_class => {
                        let (literal, rest) = source.split_once(r"\E").unwrap_or((source, ""));
                        output.push_str(&regex::escape(literal));
                        source = rest;
                    }
                    'p' | 'P' | 'x' if source.starts_with('{') => {
                        let Some(end) = source.find('}') else {
                            return Err(regex_error("invalid escape sequence", start));
                        };
                        output.push_str(&start[..2 + end + 1]);
                        source = &source[end + 1..];
                    }
                    _ => {
                        output.push('\\');
                        output.push(escape);
                    }
                }
            }
            '[' if !in_class => {
                output.push(ch);
                in_class = true;
                // A bracket following the opening bracket or negation can be literal.
                if let Some(rest) = source.strip_prefix('^') {
                    output.push('^');
                    source = rest;
                }
                if let Some(rest) = source.strip_prefix(']') {
                    output.push_str(r"\]");
                    source = rest;
                }
            }
            '[' if in_class && source.starts_with(':') => {
                if let Some(end) = source.find(":]") {
                    output.push_str(&start[..1 + end + 2]);
                    source = &source[end + 2..];
                } else {
                    output.push_str(r"\[");
                }
            }
            '[' | '&' | '~' if in_class => {
                output.push('\\');
                output.push(ch);
            }
            ']' if in_class => {
                output.push(ch);
                in_class = false;
            }
            '(' if !in_class && source.starts_with('?') => {
                let flags = &source[1..];
                if !flags.starts_with([':', 'P', '<']) {
                    for (offset, flag) in flags.char_indices() {
                        match flag {
                            'i' | 'm' | 's' | 'U' | '-' => {}
                            ')' | ':' => break,
                            _ => {
                                return Err(regex_error(
                                    "invalid or unsupported Perl syntax",
                                    &start[..2 + offset + flag.len_utf8()],
                                ));
                            }
                        }
                    }
                }
                output.push(ch);
            }
            '{' if !in_class => {
                let repeat = source.find('}').and_then(|end| {
                    let text = &source[..end];
                    let (min, max) = text.split_once(',').unwrap_or((text, text));
                    let decimal = |number: &str| {
                        !number.is_empty() && number.bytes().all(|byte| byte.is_ascii_digit())
                    };
                    (decimal(min) && (max.is_empty() || decimal(max))).then_some((end, min, max))
                });
                if let Some((end, min, max)) = repeat {
                    let min = min.parse::<u32>().unwrap_or(u32::MAX);
                    let max = if max.is_empty() {
                        min
                    } else {
                        max.parse::<u32>().unwrap_or(u32::MAX)
                    };
                    if max > 1000 || min > max {
                        return Err(regex_error("invalid repeat count", &start[..end + 2]));
                    }
                    output.push_str(&start[..end + 2]);
                    source = &source[end + 1..];
                } else {
                    output.push_str(r"\{");
                }
            }
            _ => output.push(ch),
        }
    }
    if in_class {
        return Err(regex_error("missing closing ]", pattern));
    }
    Ok(output)
}
