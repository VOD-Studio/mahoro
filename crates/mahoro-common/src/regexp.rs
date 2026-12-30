//! Compile Mihomo expressions with the caller's default flags and regexp2 diagnostics.

use std::borrow::Cow;

use fancy_regex::{CompileError, Error, ParseError, Regex, RegexOptionsBuilder};

/// The expression can override the default with inline flags. Keep its source
/// intact for diagnostics and the rule payload displayed by the controller.
pub fn compile(pattern: &str, ignore_case: bool) -> Result<Regex, String> {
    let mut builder = RegexOptionsBuilder::new();
    builder.case_insensitive(ignore_case);
    let mut expression = Cow::Borrowed(pattern);
    builder
        .build(pattern.to_owned())
        .or_else(|error| {
            // Preserve every expression already understood by fancy-regex.
            // Retry at most once, normalizing all option groups in one pass.
            if matches!(error, Error::ParseError(_, ParseError::UnknownFlag(_))) {
                expression = normalize_flags(pattern);
                if let Cow::Owned(translated) = &expression {
                    return builder.build(translated.clone());
                }
            }
            Err(error)
        })
        .map_err(|error| {
            let detail = match &error {
                Error::ParseError(_, ParseError::UnclosedOpenParen) => "missing closing )".into(),
                Error::ParseError(_, ParseError::InvalidClass) => "unterminated [] set".into(),
                Error::ParseError(_, ParseError::TrailingBackslash) => {
                    r"illegal \ at end of pattern".into()
                }
                Error::ParseError(_, ParseError::InvalidEscape(escape)) => {
                    format!("unrecognized escape sequence {escape}")
                }
                Error::ParseError(_, ParseError::UnknownFlag(flag)) => {
                    format!("unrecognized grouping construct: {flag}")
                }
                Error::ParseError(pos, ParseError::GeneralParseError(_))
                    if expression.as_bytes().get(*pos) == Some(&b')') =>
                {
                    "unexpected )".into()
                }
                Error::ParseError(pos, ParseError::TargetNotRepeatable) => {
                    if *pos > 0
                        && matches!(
                            expression.as_bytes().get(*pos - 1),
                            Some(b'*' | b'?' | b'+' | b'}')
                        )
                    {
                        "invalid nested repetition operator".into()
                    } else {
                        "missing argument to repetition operator".into()
                    }
                }
                Error::CompileError(kind) => match &**kind {
                    CompileError::InvalidBackref(index) => {
                        format!("reference to undefined group number {index}")
                    }
                    CompileError::InvalidGroupNameBackref(name) => {
                        format!("reference to undefined group name {name}")
                    }
                    _ => error.to_string(),
                },
                _ => error.to_string(),
            };
            format!("error parsing regexp: {detail} in `{pattern}`")
        })
}

// regexp2's scanOptions accepts either case and lets '+' switch back to enabling
// flags. Keep fancy-regex's distinct u/U and R options intact, not lowercased.
const FLAGS: &[u8] = b"imsxuUR";

#[derive(Default)]
struct Options {
    flags: [Option<bool>; FLAGS.len()],
    rewrite: bool,
    extended: Option<bool>,
}

impl Options {
    fn parse(header: &[u8]) -> Option<(usize, Self)> {
        let mut options = Self::default();
        let mut enable = true;
        for (len, &byte) in header.iter().enumerate() {
            match byte {
                b')' | b':' if len > 0 => return Some((len, options)),
                b'+' | b'-' => {
                    options.rewrite |= byte == b'+' || !enable;
                    enable = byte == b'+';
                }
                _ => {
                    let flag = match byte {
                        b'I' | b'M' | b'S' | b'X' => byte.to_ascii_lowercase(),
                        _ => byte,
                    };
                    let index = FLAGS.iter().position(|&code| code == flag)?;
                    options.rewrite |= flag != byte;
                    options.flags[index] = Some(enable);
                    if flag == b'x' {
                        options.extended = Some(enable);
                    }
                }
            }
        }
        None
    }

    fn write(&self, output: &mut String) {
        // fancy-regex permits only one '-' section. Last assignment wins.
        for enable in [true, false] {
            if !enable && self.flags.contains(&Some(false)) {
                output.push('-');
            }
            for (&flag, value) in FLAGS.iter().zip(self.flags) {
                if value == Some(enable) {
                    output.push(char::from(flag));
                }
            }
        }
    }
}

fn normalize_flags(pattern: &str) -> Cow<'_, str> {
    let bytes = pattern.as_bytes();
    let mut output = String::new();
    let mut copied = 0;
    // Match fancy-regex's group depth limit. Only x changes tokenization.
    let mut extended = [false; 64];
    let mut depth = 0;
    let mut classes = 0usize;
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'\\' => i += 1,
            b'[' => {
                classes += 1;
                // A leading ']' is literal, including in a negated class.
                i += usize::from(bytes.get(i + 1) == Some(&b'^'));
                i += usize::from(bytes.get(i + 1) == Some(&b']'));
            }
            b']' if classes > 0 => classes -= 1,
            _ if classes > 0 => {}
            b'#' if extended[depth] => {
                while i < bytes.len() && bytes[i] != b'\n' {
                    i += 1;
                }
            }
            b'(' if bytes[i..].starts_with(b"(?#") => {
                i += 3;
                while i < bytes.len() && bytes[i] != b')' {
                    i += if bytes[i] == b'\\' { 2 } else { 1 };
                }
            }
            b'(' => {
                let mut next = extended[depth];
                // Native capture names may themselves contain parentheses.
                let name_end = match &bytes[i..] {
                    [b'(', b'?', b'<', b'=' | b'!', ..] => None,
                    [b'(', b'?', b'<', ..] | [b'(', b'?', b'P', b'<', ..] => Some(b'>'),
                    [b'(', b'?', b'\'', ..] => Some(b'\''),
                    _ => None,
                };
                if let Some(delimiter) = name_end {
                    i += 3;
                    while i < bytes.len() && bytes[i] != delimiter {
                        i += 1;
                    }
                } else if let Some(header) = bytes[i..].strip_prefix(b"(?")
                    && let Some((len, options)) = Options::parse(header)
                {
                    i += 2;
                    next = options.extended.unwrap_or(next);
                    let signs_only = options.flags.iter().all(Option::is_none);
                    if options.rewrite || signs_only {
                        if copied == 0 {
                            output.reserve(pattern.len());
                        }
                        output.push_str(&pattern[copied..i]);
                        options.write(&mut output);
                        copied = i + len;
                        if signs_only && bytes[copied] == b')' {
                            output.push(':');
                        }
                    }
                    i += len;
                    if bytes[i] == b')' {
                        extended[depth] = next;
                        i += 1;
                        continue;
                    }
                }
                depth += 1;
                if depth == extended.len() {
                    break;
                }
                extended[depth] = next;
            }
            b')' => depth = depth.saturating_sub(1),
            _ => {}
        }
        i += 1;
    }
    if copied == 0 {
        return Cow::Borrowed(pattern);
    }
    output.push_str(&pattern[copied..]);
    Cow::Owned(output)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn regexp2_flags_apply_in_order_and_restore_the_enclosing_scope() {
        assert!(compile("(?I)hk", false).unwrap().is_match("HK").unwrap());
        let regex = compile("(?IM)^(?-I+SX:h k . a)b$", false).unwrap();
        assert!(regex.is_match("skip\nhk\naB\nskip").unwrap());
        assert!(!regex.is_match("skip\nHK\naB\nskip").unwrap());
        let regex = compile("^(?i-I+i:hk)(?--I)us$", true).unwrap();
        assert!(regex.is_match("HKus").unwrap());
        assert!(!regex.is_match("HKUS").unwrap());
    }

    #[test]
    fn flags_are_not_literals_classes_or_comments() {
        let pattern = r"^\(?I:[^](?I)][a[(?I)]](?# (?I)(?I)hk$";
        assert_eq!(
            normalize_flags(pattern),
            r"^\(?I:[^](?I)][a[(?I)]](?# (?I)(?i)hk$"
        );
        let regex = compile(r"^\(?I:[(?I)](?I)hk$", false).unwrap();
        assert!(regex.is_match("(I:IHK").unwrap());
        assert!(!regex.is_match("(I:iHK").unwrap());
        let regex = compile(r"^\\(?I)hk$", false).unwrap();
        assert!(regex.is_match(r"\HK").unwrap());
    }

    #[test]
    fn scoped_extended_mode_skips_only_real_comments() {
        let pattern = "(?X:# (?I) [\n(?-X:#(?I)hk)\\#)(?I)us";
        assert_eq!(
            normalize_flags(pattern),
            "(?x:# (?I) [\n(?-x:#(?i)hk)\\#)(?i)us"
        );
        assert!(compile(pattern, false).unwrap().is_match("#HK#US").unwrap());
        let regex = compile("((?X)h k)#(?I)us", false).unwrap();
        assert!(regex.is_match("hk#US").unwrap());
    }

    #[test]
    fn native_flags_and_original_error_payload_are_preserved() {
        let regex = compile("(?<tag(?I)>hk)(?I)us", false).unwrap();
        let captures = regex.captures("hkUS").unwrap().unwrap();
        assert_eq!(captures.name("tag(?I)").unwrap().as_str(), "hk");
        let regex = compile("(?U)a+(?I)", false).unwrap();
        assert_eq!(regex.find("aaa").unwrap().unwrap().as_str(), "a");
        assert_eq!(
            compile("(?I-i+M)hk)", false).unwrap_err(),
            "error parsing regexp: unexpected ) in `(?I-i+M)hk)`"
        );
        assert!(compile("(?IQ)hk", false).is_err());
    }

    #[test]
    fn case_defaults_are_local_to_each_use() {
        assert!(
            !compile("EXAMPLE", false)
                .unwrap()
                .is_match("example")
                .unwrap()
        );
        assert!(
            compile("EXAMPLE", true)
                .unwrap()
                .is_match("example")
                .unwrap()
        );
        assert!(
            compile("(?i)EXAMPLE", false)
                .unwrap()
                .is_match("example")
                .unwrap()
        );
        assert!(
            !compile("(?-i)EXAMPLE", true)
                .unwrap()
                .is_match("example")
                .unwrap()
        );
    }
}
