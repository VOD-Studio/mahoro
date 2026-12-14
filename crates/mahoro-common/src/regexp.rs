//! Compile Mihomo expressions with the caller's default flags and regexp2 diagnostics.

use fancy_regex::{CompileError, Error, ParseError, Regex, RegexBuilder};

/// The expression can override the default with inline flags. Keep its source
/// intact for diagnostics and the rule payload displayed by the controller.
pub fn compile(pattern: &str, ignore_case: bool) -> Result<Regex, String> {
    RegexBuilder::new(pattern)
        .case_insensitive(ignore_case)
        .build()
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
                    if pattern.as_bytes().get(*pos) == Some(&b')') =>
                {
                    "unexpected )".into()
                }
                Error::ParseError(pos, ParseError::TargetNotRepeatable) => {
                    if *pos > 0
                        && matches!(
                            pattern.as_bytes().get(*pos - 1),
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

#[cfg(test)]
mod tests {
    use super::*;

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
