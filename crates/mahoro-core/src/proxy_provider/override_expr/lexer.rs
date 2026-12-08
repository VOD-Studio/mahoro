use super::{Operation, Operator, Result};

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Kind {
    End,
    Dot,
    Ident,
    String,
    Number,
    OpenParen,
    CloseParen,
    OpenArray,
    CloseArray,
    OpenMap,
    CloseMap,
    Comma,
    Semicolon,
    Colon,
    Pipe,
    Assign(Operation),
    Binary(Operator),
}

#[derive(Clone, Copy)]
pub(super) struct Token<'a> {
    pub(super) kind: Kind,
    pub(super) text: &'a str,
    pub(super) start: usize,
}

impl Token<'_> {
    pub(super) fn error(self, message: impl std::fmt::Display) -> String {
        format!("column {}: {message}", self.start + 1)
    }
}

pub(super) fn tokenize(source: &str) -> Result<Vec<Token<'_>>> {
    use Kind::*;
    use Operation::Compound;
    use Operator::*;

    let bytes = source.as_bytes();
    let mut tokens = Vec::new();
    let mut position = 0;
    while let Some(&byte) = bytes.get(position) {
        let start = position;
        position += 1;
        let next_is_equal = bytes.get(position) == Some(&b'=');
        let kind = match byte {
            b'#' => break,
            b if char::from(b).is_whitespace() => continue,
            b'.' => Dot,
            b'(' => OpenParen,
            b')' => CloseParen,
            b'[' => OpenArray,
            b']' => CloseArray,
            b'{' => OpenMap,
            b'}' => CloseMap,
            b',' => Comma,
            b';' => Semicolon,
            b':' => Colon,
            b'~' => Ident,
            b'|' if next_is_equal => Assign(Operation::Update),
            b'|' => Pipe,
            b'+' if next_is_equal => Assign(Compound(Add)),
            b'+' => Binary(Add),
            b'-' if next_is_equal => Assign(Compound(Subtract)),
            b'-' => Binary(Subtract),
            b'*' if next_is_equal => Assign(Compound(Multiply)),
            b'*' => Binary(Multiply),
            b'/' if bytes.get(position) == Some(&b'/') => Binary(Alternative),
            b'/' => Binary(Divide),
            b'%' => Binary(Modulo),
            b'=' if next_is_equal => Binary(Equal),
            b'=' => Assign(Operation::Assign),
            b'!' if next_is_equal => Binary(NotEqual),
            b'<' if next_is_equal => Binary(LessEqual),
            b'<' => Binary(Less),
            b'>' if next_is_equal => Binary(GreaterEqual),
            b'>' => Binary(Greater),
            b'"' => {
                let end = string_end(bytes, position)
                    .ok_or_else(|| format!("unterminated string at column {}", start + 1))?;
                tokens.push(Token {
                    kind: String,
                    text: &source[position..end],
                    start,
                });
                position = end + 1;
                continue;
            }
            b'0'..=b'9' => {
                position = number_end(bytes, start);
                Number
            }
            b if b.is_ascii_alphabetic() || b == b'_' => {
                while bytes
                    .get(position)
                    .is_some_and(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-'))
                {
                    position += 1;
                }
                Ident
            }
            b => {
                return Err(format!(
                    "unexpected {:?} at column {}",
                    char::from(b),
                    start + 1
                ));
            }
        };
        if matches!(
            kind,
            Assign(Operation::Update | Compound(_))
                | Binary(Alternative | Equal | NotEqual | LessEqual | GreaterEqual)
        ) {
            position += 1;
        }
        tokens.push(Token {
            kind,
            text: &source[start..position],
            start,
        });
    }
    tokens.push(Token {
        kind: End,
        text: "",
        start: bytes.len(),
    });
    Ok(tokens)
}

pub(super) fn string_end(bytes: &[u8], mut position: usize) -> Option<usize> {
    while let Some(byte) = bytes.get(position) {
        match byte {
            b'"' => return Some(position),
            b'\\' => position += 2,
            _ => position += 1,
        }
    }
    None
}

fn number_end(bytes: &[u8], mut position: usize) -> usize {
    if matches!(bytes.get(position..position + 2), Some(b"0x" | b"0X")) {
        position += 2;
        while bytes.get(position).is_some_and(u8::is_ascii_hexdigit) {
            position += 1;
        }
        return position;
    }
    let digits_end = |mut index| {
        while bytes.get(index).is_some_and(u8::is_ascii_digit) {
            index += 1;
        }
        index
    };
    position = digits_end(position);
    if bytes.get(position) == Some(&b'.') {
        position = digits_end(position + 1);
    }
    if matches!(bytes.get(position), Some(b'e' | b'E')) {
        position += 1;
        if matches!(bytes.get(position), Some(b'+' | b'-')) {
            position += 1;
        }
        position = digits_end(position);
    }
    position
}

pub(super) fn decode_string(raw: &str, column: usize) -> Result<std::string::String> {
    let mut decoded = std::string::String::new();
    let mut chars = raw.char_indices();
    while let Some((position, ch)) = chars.next() {
        if ch != '\\' {
            decoded.push(ch);
            continue;
        }
        let (_, escaped) = chars
            .next()
            .ok_or_else(|| format!("invalid string escape at column {}", column + position))?;
        match escaped {
            'n' => decoded.push('\n'),
            '\\' | '"' => decoded.push(escaped),
            _ => {
                decoded.push('\\');
                decoded.push(escaped);
            }
        }
    }
    Ok(decoded)
}
