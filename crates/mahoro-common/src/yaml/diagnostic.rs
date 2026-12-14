//! Syntax messages rendered with yaml.v3's distinction between parser and scanner lines.

use granit_parser::{ErrorKind, Event, Parser, ScanError, Scanner, StrInput, TokenType};

const LINE_BREAKS: [char; 5] = ['\n', '\r', '\u{85}', '\u{2028}', '\u{2029}'];

pub(super) fn syntax_error(input: &str) -> Option<String> {
    // yaml.v3 reads the document before checking field types. Deserialization
    // may already have stopped at a field while a later syntax error is present.
    let mut parser = Parser::new_from_str(input);
    let mut collections = Vec::new();
    while let Some(event) = parser.next_event() {
        match event {
            Ok((Event::SequenceStart { .. } | Event::MappingStart { .. }, span)) => {
                collections.push(span.start.line());
            }
            Ok((Event::SequenceEnd { .. } | Event::MappingEnd { .. }, _)) => {
                collections.pop();
            }
            Ok((Event::DocumentEnd { .. }, _)) => return None,
            Ok(_) => {}
            Err(error) => return format_error(input, &error, collections.last().copied()),
        }
    }
    None
}

fn format_error(input: &str, error: &ScanError, collection: Option<usize>) -> Option<String> {
    let marker = error.marker();
    let line = marker.line();
    let scanner_line = if line > 1 { line } else { 0 };
    // yaml.v3 uses zero-based parser marks, but one-based scanner marks when a
    // line is reported. A nonzero context mark takes precedence over the error.
    let parser_line = collection
        .filter(|&context| context > 1)
        .unwrap_or(line)
        .saturating_sub(1);
    let (line, message) = match error.kind() {
        ErrorKind::UnclosedFlowCollection { open } => {
            flow_end(input.get(marker.byte_offset()?..)?, line, *open)?
        }
        ErrorKind::MismatchedFlowCollectionEnd { open, close } => {
            if line == 1
                && !input
                    .get(marker.byte_offset()?..)?
                    .lines()
                    .next()?
                    .contains(*close)
            {
                return None;
            }
            (line - 1, flow_message(*open)?)
        }
        ErrorKind::ExpectedFlowSequenceSeparator | ErrorKind::UnexpectedEofFlowSequence => {
            (parser_line, flow_message('[')?)
        }
        ErrorKind::ExpectedFlowMappingSeparator | ErrorKind::UnexpectedEofFlowMapping => {
            (parser_line, flow_message('{')?)
        }
        ErrorKind::ExpectedBlockMappingKey => (parser_line, "did not find expected key"),
        ErrorKind::ExpectedBlockSequenceEntry => {
            (parser_line, "did not find expected '-' indicator")
        }
        ErrorKind::ExpectedNodeContent | ErrorKind::MisplacedFlowCollectionEnd => {
            (line - 1, "did not find expected node content")
        }
        ErrorKind::UnexpectedCharacter { character } if character.is_control() => {
            (0, "control characters are not allowed")
        }
        ErrorKind::UnexpectedCharacter { .. } | ErrorKind::TabInBlockIndentation => {
            (scanner_line, "found character that cannot start any token")
        }
        ErrorKind::SimpleKeyExpected => (scanner_line, "could not find expected ':'"),
        ErrorKind::UnknownQuotedScalarEscape => (scanner_line, "found unknown escape character"),
        ErrorKind::InvalidQuotedScalarHexEscape => {
            // The misspelling is part of yaml.v3's public scanner diagnostic.
            (scanner_line, "did not find expected hexdecimal number")
        }
        ErrorKind::MappingValueNotAllowed => (
            scanner_line,
            "mapping values are not allowed in this context",
        ),
        ErrorKind::UnclosedQuotedScalar => unclosed_quote(input, line),
        ErrorKind::InvalidTrailingDoubleQuotedScalar
        | ErrorKind::InvalidTrailingSingleQuotedScalar => {
            // The reference scans adjacent scalars separately. A new quote
            // without a matching terminator is reported before the parser
            // has a chance to complain about the missing separator.
            let suffix = input.get(marker.byte_offset()?..)?;
            if suffix.starts_with(['"', '\''])
                && Scanner::new(StrInput::new(suffix)).any(|token| {
                    token.is_err_and(|err| matches!(err.kind(), ErrorKind::UnclosedQuotedScalar))
                })
            {
                unclosed_quote(input, line)
            } else {
                let open = flow_context(input.get(..marker.byte_offset()?)?);
                (
                    parser_line,
                    open.and_then(flow_message)
                        .unwrap_or("did not find expected key"),
                )
            }
        }
        ErrorKind::UnknownAnchor => {
            let name = input
                .get(marker.byte_offset()?..)?
                .strip_prefix('*')?
                .split(|ch: char| !ch.is_ascii_alphanumeric() && !matches!(ch, '_' | '-'))
                .next()
                .filter(|name| !name.is_empty())?;
            return Some(format!("yaml: unknown anchor '{name}' referenced"));
        }
        _ => return None,
    };
    Some(if line == 0 {
        format!("yaml: {message}")
    } else {
        format!("yaml: line {line}: {message}")
    })
}

fn flow_message(open: char) -> Option<&'static str> {
    match open {
        '[' => Some("did not find expected ',' or ']'"),
        '{' => Some("did not find expected ',' or '}'"),
        _ => None,
    }
}

fn unclosed_quote(input: &str, line: usize) -> (usize, &'static str) {
    let end = if line > 1 {
        line
    } else {
        input.replace("\r\n", "\n").matches(LINE_BREAKS).count() + 1
    };
    (
        if end > 1 { end } else { 0 },
        "found unexpected end of stream",
    )
}

fn flow_context(prefix: &str) -> Option<char> {
    let mut flow = Vec::new();
    for token in Scanner::new(StrInput::new(prefix)).map_while(Result::ok) {
        match token.token_type() {
            TokenType::FlowSequenceStart { .. } => flow.push('['),
            TokenType::FlowMappingStart { .. } => flow.push('{'),
            TokenType::FlowSequenceEnd { .. } | TokenType::FlowMappingEnd { .. } => {
                flow.pop();
            }
            _ => {}
        }
    }
    flow.pop()
}

fn flow_end(input: &str, opening_line: usize, open: char) -> Option<(usize, &'static str)> {
    // Only scan the innermost unfinished collection. A surrounding flow
    // collection can keep the scanner from emitting the final scalar.
    let normalized = input.replace("\r\n", "\n");
    let mut offset = 0;
    let mut eof_line = opening_line.saturating_sub(1);
    for line in normalized.split_inclusive(LINE_BREAKS) {
        if eof_line >= opening_line && is_document_marker(line) {
            break;
        }
        offset += line.len();
        eof_line += 1;
    }

    // Close the collection on a fresh line for token lookahead only. This
    // keeps the synthetic closer outside comments, including at physical EOF.
    let mut prefix = normalized[..offset].to_owned();
    prefix.push('\n');
    prefix.push(match open {
        '[' => ']',
        '{' => '}',
        _ => return None,
    });
    let last = Scanner::new(StrInput::new(&prefix))
        .map_while(Result::ok)
        .take_while(|token| {
            token
                .span()
                .start
                .byte_offset()
                .is_some_and(|start| start < offset)
        })
        .filter(|token| !matches!(token.token_type(), TokenType::Comment { .. }))
        .last()?;
    if matches!(
        last.token_type(),
        TokenType::FlowMappingStart { .. }
            | TokenType::FlowSequenceStart { .. }
            | TokenType::FlowEntry { .. }
            | TokenType::Value { .. }
    ) {
        return Some((eof_line, "did not find expected node content"));
    }
    let context = if opening_line > 1 {
        opening_line - 1
    } else {
        eof_line
    };
    Some((context, flow_message(open)?))
}

fn is_document_marker(line: &str) -> bool {
    let text = line.trim_end_matches(LINE_BREAKS);
    ["---", "..."].iter().any(|marker| {
        text.strip_prefix(marker)
            .is_some_and(|rest| rest.is_empty() || rest.starts_with([' ', '\t']))
    })
}

#[cfg(test)]
mod tests {
    use super::syntax_error;

    #[test]
    fn unfinished_flow_reports_the_expected_node_or_separator() {
        for (input, line, message) in [
            ("x: [", 1, "did not find expected node content"),
            ("x: [a,\n# ]", 2, "did not find expected node content"),
            ("x: [{a: 1\n", 1, "did not find expected ',' or '}'"),
            ("x: [{a:\n", 1, "did not find expected node content"),
            (
                "# first\r\nx: [a\r\n",
                1,
                "did not find expected ',' or ']'",
            ),
            (
                "# first\r\nx: [\r\n---\r\n",
                2,
                "did not find expected node content",
            ),
        ] {
            assert_eq!(
                syntax_error(input),
                Some(format!("yaml: line {line}: {message}")),
                "{input:?}"
            );
        }
    }
}
