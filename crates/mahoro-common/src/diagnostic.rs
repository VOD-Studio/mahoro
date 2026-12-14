use std::borrow::Cow;
use std::fmt::Write as _;
use std::sync::LazyLock;

/// Formats a string literal with Go's printable-character and escape rules.
pub fn quote(value: &str) -> String {
    static PRINTABLE: LazyLock<regex::Regex> = LazyLock::new(|| {
        regex::Regex::new(r"^[\p{L}\p{M}\p{N}\p{P}\p{S}]$").expect("valid Unicode character class")
    });
    let mut out = String::from("\"");
    for character in value.chars() {
        match character {
            '\u{7}' => out.push_str("\\a"),
            '\u{8}' => out.push_str("\\b"),
            '\u{b}' => out.push_str("\\v"),
            '\u{c}' => out.push_str("\\f"),
            '\n' | '\r' | '\t' | '"' | '\\' => out.extend(character.escape_debug()),
            '\0'..='\u{1f}' | '\u{7f}' => {
                let _ = write!(out, "\\x{:02x}", u32::from(character));
            }
            c if c.is_ascii() || PRINTABLE.is_match(c.encode_utf8(&mut [0; 4])) => {
                out.push(c);
            }
            _ => {
                let code = u32::from(character);
                if code <= 0xffff {
                    let _ = write!(out, "\\u{code:04x}");
                } else {
                    let _ = write!(out, "\\U{code:08x}");
                }
            }
        }
    }
    out.push('"');
    out
}

/// Formats a Go diagnostic passed as a printf template with no arguments.
pub fn format_without_arguments(mut template: &str) -> Cow<'_, str> {
    if !template.contains('%') {
        return Cow::Borrowed(template);
    }
    let mut output = String::with_capacity(template.len());
    while let Some((literal, rest)) = template.split_once('%') {
        output.push_str(literal);
        let mut specifier = rest.trim_start_matches(['#', '0', '+', '-', ' ']);
        let mut bad_index = false;
        let mut indexed = consume_argument_index(&mut specifier, &mut bad_index);
        if let Some(rest) = specifier.strip_prefix('*') {
            output.push_str("%!(BADWIDTH)");
            specifier = rest;
            indexed = false;
        } else {
            specifier = skip_decimal(specifier);
        }
        if specifier.len() > 1
            && let Some(rest) = specifier.strip_prefix('.')
        {
            specifier = rest;
            indexed = consume_argument_index(&mut specifier, &mut bad_index);
            if let Some(rest) = specifier.strip_prefix('*') {
                output.push_str("%!(BADPREC)");
                specifier = rest;
                indexed = false;
            } else {
                specifier = skip_decimal(specifier);
            }
        }
        if !indexed {
            consume_argument_index(&mut specifier, &mut bad_index);
        }
        let Some(verb) = specifier.chars().next() else {
            output.push_str("%!(NOVERB)");
            return Cow::Owned(output);
        };
        match verb {
            '%' => output.push('%'),
            _ if bad_index => {
                let _ = write!(output, "%!{verb}(BADINDEX)");
            }
            _ => {
                let _ = write!(output, "%!{verb}(MISSING)");
            }
        }
        template = &specifier[verb.len_utf8()..];
    }
    output.push_str(template);
    Cow::Owned(output)
}

fn consume_argument_index(template: &mut &str, bad_index: &mut bool) -> bool {
    let Some(rest) = template.strip_prefix('[') else {
        return false;
    };
    *bad_index = true;
    let Some((digits, remainder)) = rest.split_once(']') else {
        *template = rest;
        return false;
    };
    if digits.is_empty() && remainder.is_empty() {
        *template = rest;
    } else {
        *template = remainder;
    }
    !digits.is_empty() && digits.bytes().all(|byte| byte.is_ascii_digit())
}

fn skip_decimal(input: &str) -> &str {
    let mut value = 0;
    for (index, byte) in input.bytes().enumerate() {
        if !byte.is_ascii_digit() {
            return &input[index..];
        }
        if value > 1_000_000 {
            return "";
        }
        value = value * 10 + u32::from(byte - b'0');
    }
    ""
}
