//! Go regexp syntax shared by proxy provider expressions and Realm listeners.

use regex::Regex;
use regex_syntax::ast::{ErrorKind, parse::ParserBuilder};

type Result<T> = std::result::Result<T, String>;

/// Compiles a Go regular expression with ASCII Perl classes and Go diagnostics.
pub fn compile(pattern: &str) -> Result<Regex> {
    let translated = translate(pattern)?;
    let ast = ParserBuilder::new()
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
                RepetitionMissing => {
                    let tail = &translated[span.start.offset..];
                    let width = if tail.starts_with('{') {
                        tail.find('}').map_or(0, |end| end + 1)
                    } else {
                        tail.chars().next().map_or(0, char::len_utf8)
                    };
                    let width = width + usize::from(tail[width..].starts_with('?'));
                    ("missing argument to repetition operator", &tail[..width])
                }
                NestLimitExceeded(_) => ("expression nests too deeply", pattern),
                UnsupportedLookAround | FlagUnrecognized => {
                    ("invalid or unsupported Perl syntax", token)
                }
                _ => return error.to_string(),
            };
            regex_error(message, expression)
        })?;
    regex::RegexBuilder::new(&translated)
        .octal(true)
        .build()
        .map_err(|error| {
            if let Err(error) =
                regex_syntax::hir::translate::Translator::new().translate(&translated, &ast)
            {
                use regex_syntax::hir::ErrorKind;
                if matches!(
                    error.kind(),
                    ErrorKind::UnicodePropertyNotFound | ErrorKind::UnicodePropertyValueNotFound
                ) {
                    let span = error.span();
                    return regex_error(
                        "invalid character class range",
                        &translated[span.start.offset..span.end.offset],
                    );
                }
            }
            error.to_string()
        })
}

fn regex_error(message: &str, expression: &str) -> String {
    format!("error parsing regexp: {message}: `{expression}`")
}

fn translate(mut source: &str) -> Result<String> {
    let mut class = "";
    let mut repeat = None;
    let mut output = String::with_capacity(source.len());
    let mut in_class = false;
    while let Some(ch) = source.chars().next() {
        let start = source;
        let previous = repeat.take();
        source = &source[ch.len_utf8()..];
        match ch {
            '\\' => {
                let Some(escape) = source.chars().next() else {
                    return Err(regex_error("trailing backslash at end of expression", ""));
                };
                source = &source[escape.len_utf8()..];
                match escape {
                    '1'..='9'
                        if !matches!(source.as_bytes().first(), Some(b'0'..=b'7'))
                            || escape > '7' =>
                    {
                        return Err(regex_error("invalid escape sequence", &start[..2]));
                    }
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
                class = start;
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
                    let name = &source[1..end];
                    if !matches!(
                        name.strip_prefix('^').unwrap_or(name),
                        "alnum"
                            | "alpha"
                            | "ascii"
                            | "blank"
                            | "cntrl"
                            | "digit"
                            | "graph"
                            | "lower"
                            | "print"
                            | "punct"
                            | "space"
                            | "upper"
                            | "word"
                            | "xdigit"
                    ) {
                        return Err(regex_error(
                            "invalid character class range",
                            &start[..1 + end + 2],
                        ));
                    }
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
                let prefix = group_prefix(start)?;
                if prefix != "(?)" {
                    output.push_str(prefix);
                }
                source = &start[prefix.len()..];
            }
            '?' | '*' | '+' if !in_class => {
                output.push(ch);
                repeat = Some(start);
            }
            '{' if !in_class => {
                let range = source.find('}').and_then(|end| {
                    let text = &source[..end];
                    let (min, max) = text.split_once(',').unwrap_or((text, text));
                    let decimal = |number: &str| {
                        !number.is_empty()
                            && (number == "0" || !number.starts_with('0'))
                            && number.bytes().all(|byte| byte.is_ascii_digit())
                    };
                    (decimal(min) && (max.is_empty() || decimal(max))).then_some((end, min, max))
                });
                if let Some((end, min, max)) = range {
                    let min = min.parse::<u32>().unwrap_or(u32::MAX);
                    let max = if max.is_empty() {
                        min
                    } else {
                        max.parse::<u32>().unwrap_or(u32::MAX)
                    };
                    if max > 1000 || min > max {
                        return Err(regex_error("invalid repeat count", &start[..end + 2]));
                    }
                    repeat = Some(start);
                    output.push_str(&start[..end + 2]);
                    source = &source[end + 1..];
                } else {
                    output.push_str(r"\{");
                }
            }
            _ => output.push(ch),
        }
        if repeat.is_some() {
            if let Some(rest) = source.strip_prefix('?') {
                output.push('?');
                source = rest;
            }
            if let Some(op) = previous {
                return Err(regex_error(
                    "invalid nested repetition operator",
                    &op[..op.len() - source.len()],
                ));
            }
        }
    }
    if in_class {
        return Err(regex_error("missing closing ]", class));
    }
    Ok(output)
}

fn group_prefix(start: &str) -> Result<&str> {
    let flags = &start[2..];
    if let Some(name) = flags.strip_prefix("P<").or_else(|| flags.strip_prefix('<')) {
        let Some((name, rest)) = name.split_once('>') else {
            return Err(regex_error("invalid named capture", start));
        };
        let prefix = &start[..start.len() - rest.len()];
        if name.is_empty() || !name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_') {
            return Err(regex_error("invalid named capture", prefix));
        }
        return Ok(prefix);
    }
    let mut subtract = false;
    let mut saw_flag = false;
    for (offset, flag) in flags.char_indices() {
        let prefix = &start[..2 + offset + flag.len_utf8()];
        match flag {
            'i' | 'm' | 's' | 'U' => saw_flag = true,
            '-' if !subtract => {
                subtract = true;
                saw_flag = false;
            }
            ')' | ':' if !subtract || saw_flag => return Ok(prefix),
            _ => return Err(regex_error("invalid or unsupported Perl syntax", prefix)),
        }
    }
    Err(regex_error("invalid or unsupported Perl syntax", start))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn go_pattern_classes_and_literal_quoting() {
        let re = compile(r"(?i)^\Qzone.\E\w+-[[:digit:]]+\z").unwrap();
        assert!(re.is_match("Zone.us_A-07"));
        assert!(!re.is_match("zoneXtest-5"));
        assert!(!re.is_match("zone.地-5"));
        assert!(!re.is_match("zone.test-١"));
        assert!(compile(r"^a{01}\141+?$").unwrap().is_match("a{01}aaa"));
        assert!(compile(r"^\p{Greek}+$").unwrap().is_match("λ"));
    }

    #[test]
    fn go_diagnostics_identify_the_offending_expression() {
        for (pattern, detail, expression) in [
            ("left[", "missing closing ]", "["),
            ("[[:bogus:]]", "invalid character class range", "[:bogus:]"),
            (
                r"\p{unknown}",
                "invalid character class range",
                r"\p{unknown}",
            ),
            (r"\1", "invalid escape sequence", r"\1"),
            ("x*+", "invalid nested repetition operator", "*+"),
            ("*?", "missing argument to repetition operator", "*?"),
            ("(?=abc)", "invalid or unsupported Perl syntax", "(?="),
            ("(?<=abc)", "invalid named capture", "(?<=abc)"),
            ("a{1001}", "invalid repeat count", "{1001}"),
        ] {
            assert_eq!(
                compile(pattern).unwrap_err(),
                format!("error parsing regexp: {detail}: `{expression}`"),
                "{pattern}"
            );
        }
    }
}
