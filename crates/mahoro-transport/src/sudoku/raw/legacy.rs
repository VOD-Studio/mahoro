//! The optional HTTP/1.1 prefix used before the legacy Sudoku handshake.

use std::fmt::Write as _;
use std::io;

use base64::Engine as _;
use rand::RngExt as _;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

use super::{invalid_data, invalid_input};

const USER_AGENTS: [&str; 8] = [
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36",
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/121.0.0.0 Safari/537.36",
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:121.0) Gecko/20100101 Firefox/121.0",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.2 Safari/605.1.15",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 14_2_1) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.2 Safari/605.1.15",
    "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36",
    "Mozilla/5.0 (iPhone; CPU iPhone OS 17_2 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.2 Mobile/15E148 Safari/604.1",
    "Mozilla/5.0 (Linux; Android 14; Pixel 7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/121.0.0.0 Mobile Safari/537.36",
];

const ACCEPTS: [&str; 4] = [
    "text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,*/*;q=0.8",
    "application/json, text/plain, */*",
    "application/octet-stream",
    "*/*",
];
const LANGUAGES: [&str; 5] = [
    "en-US,en;q=0.9",
    "en-GB,en;q=0.9",
    "zh-CN,zh;q=0.9,en-US;q=0.8,en;q=0.7",
    "ja-JP,ja;q=0.9,en-US;q=0.8,en;q=0.7",
    "de-DE,de;q=0.9,en-US;q=0.8,en;q=0.7",
];
const ENCODINGS: [&str; 3] = ["gzip, deflate, br", "gzip, deflate", "br, gzip, deflate"];
pub(crate) const HTTPMASK_COVER_PATHS: [&str; 10] = [
    "/api/v1/upload",
    "/data/sync",
    "/uploads/raw",
    "/api/report",
    "/feed/update",
    "/v2/events",
    "/v1/telemetry",
    "/session",
    "/stream",
    "/ws",
];
const CONTENT_TYPES: [&str; 3] = [
    "application/octet-stream",
    "application/x-protobuf",
    "application/json",
];
const METHODS: [&[u8]; 7] = [
    b"POST ",
    b"GET ",
    b"HEAD ",
    b"PUT ",
    b"DELETE ",
    b"OPTIONS ",
    b"PATCH ",
];
const LINE_CAPACITY: usize = 4096;

pub(crate) fn random_cover_headers() -> [(&'static str, &'static str); 4] {
    let mut rng = rand::rng();
    [
        (
            "User-Agent",
            USER_AGENTS[rng.random_range(0..USER_AGENTS.len())],
        ),
        ("Accept", ACCEPTS[rng.random_range(0..ACCEPTS.len())]),
        (
            "Accept-Language",
            LANGUAGES[rng.random_range(0..LANGUAGES.len())],
        ),
        (
            "Accept-Encoding",
            ENCODINGS[rng.random_range(0..ENCODINGS.len())],
        ),
    ]
}

enum Template {
    WebSocket([u8; 16]),
    Upload {
        content_type: &'static str,
        content_length: usize,
        requested_with: bool,
        referer: bool,
    },
}

struct Header {
    path: &'static str,
    user_agent: &'static str,
    accept: &'static str,
    language: &'static str,
    encoding: &'static str,
    template: Template,
}

impl Header {
    fn random() -> Self {
        let mut rng = rand::rng();
        let template = if rng.random_range(0..10) < 2 {
            let mut key = [0; 16];
            rng.fill(&mut key);
            Template::WebSocket(key)
        } else {
            Template::Upload {
                content_type: CONTENT_TYPES[rng.random_range(0..CONTENT_TYPES.len())],
                content_length: rng.random_range(4096..=10 * 1024 * 1024),
                requested_with: rng.random_range(0..2) == 0,
                referer: rng.random_range(0..3) == 0,
            }
        };
        let path = HTTPMASK_COVER_PATHS[rng.random_range(0..HTTPMASK_COVER_PATHS.len())];
        let [(_, user_agent), (_, accept), (_, language), (_, encoding)] = random_cover_headers();
        Self {
            path,
            user_agent,
            accept,
            language,
            encoding,
            template,
        }
    }

    fn encode(&self, host: &str, root: &str) -> String {
        let method = match self.template {
            Template::WebSocket(_) => "GET",
            Template::Upload { .. } => "POST",
        };
        let slash = if root.is_empty() { "" } else { "/" };
        let mut header = format!(
            "{method} {slash}{root}{} HTTP/1.1\r\nHost: {host}\r\n\
             User-Agent: {}\r\nAccept: {}\r\nAccept-Language: {}\r\nAccept-Encoding: {}\r\n\
             Connection: keep-alive\r\nCache-Control: no-cache\r\nPragma: no-cache\r\n",
            self.path, self.user_agent, self.accept, self.language, self.encoding
        );

        match self.template {
            Template::WebSocket(key) => {
                let key = base64::engine::general_purpose::STANDARD.encode(key);
                let host = trim_port_for_host(host);
                let _ = write!(
                    header,
                    "Upgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Version: 13\r\n\
                     Sec-WebSocket-Key: {key}\r\nOrigin: https://{host}\r\n"
                );
            }
            Template::Upload {
                content_type,
                content_length,
                requested_with,
                referer,
            } => {
                let _ = write!(
                    header,
                    "Content-Type: {content_type}\r\nContent-Length: {content_length}\r\n"
                );
                if requested_with {
                    header.push_str("X-Requested-With: XMLHttpRequest\r\n");
                }
                if referer {
                    let _ = write!(header, "Referer: https://{}/\r\n", trim_port_for_host(host));
                }
            }
        }
        header.push_str("\r\n");
        header
    }
}

fn trim_port_for_host(address: &str) -> &str {
    let Some((host, port)) = address.rsplit_once(':') else {
        return address;
    };
    if port.contains(['[', ']']) {
        return address;
    }
    if let Some(host) = host
        .strip_prefix('[')
        .and_then(|host| host.strip_suffix(']'))
    {
        if !host.is_empty() && !host.contains(['[', ']']) {
            return host;
        }
    } else if !host.is_empty() && !host.contains(['[', ']', ':']) {
        return host;
    }
    address
}

/// Normalize and validate the optional single segment used by HTTPMask requests.
pub fn validate_legacy_path_root(root: &str) -> io::Result<&str> {
    let root = root.trim();
    if root.is_empty() {
        return Ok("");
    }
    let root = root.trim_matches('/');
    if root.is_empty() || root.contains('/') {
        return Err(invalid_input(
            "invalid http-mask-path-root: must be a single path segment",
        ));
    }
    if let Some(byte) = root
        .bytes()
        .find(|byte| !byte.is_ascii_alphanumeric() && !matches!(byte, b'_' | b'-'))
    {
        let character = match byte {
            7 => "'\\a'".to_owned(),
            8 => "'\\b'".to_owned(),
            12 => "'\\f'".to_owned(),
            11 => "'\\v'".to_owned(),
            byte if byte.is_ascii_control() && !matches!(byte, b'\t' | b'\r' | b'\n') => {
                format!("'\\x{byte:02x}'")
            }
            byte => format!("{:?}", char::from(byte)),
        };
        return Err(invalid_input(format!(
            "invalid http-mask-path-root: contains invalid character {character}"
        )));
    }
    Ok(root)
}

pub(super) async fn write_header(
    io: &mut (impl AsyncWrite + Unpin),
    host: &str,
    path_root: &str,
) -> io::Result<()> {
    let root = validate_legacy_path_root(path_root)?;
    let header = Header::random().encode(host, root);
    io.write_all(header.as_bytes())
        .await
        .map_err(|error| io::Error::new(error.kind(), format!("write http mask failed: {error}")))
}

/// Inspect or consume a mask. Leave complete lines and read-ahead in `probe` for fallback.
pub(super) async fn read_header(
    io: &mut (impl AsyncRead + Unpin),
    probe: &mut Vec<u8>,
) -> io::Result<usize> {
    let mut chunk = [0; LINE_CAPACITY];
    while probe.len() < 4 {
        let n = io.read(&mut chunk).await?;
        if n == 0 {
            return Ok(0);
        }
        probe.extend_from_slice(&chunk[..n]);
    }
    if !looks_like_header(probe) {
        return Ok(0);
    }
    consume_header(io, probe, &mut chunk)
        .await
        .map_err(|error| io::Error::new(error.kind(), format!("invalid http header: {error}")))
}

pub(super) fn looks_like_header(probe: &[u8]) -> bool {
    METHODS.iter().any(|method| probe.starts_with(&method[..4]))
}

async fn consume_header(
    io: &mut (impl AsyncRead + Unpin),
    probe: &mut Vec<u8>,
    chunk: &mut [u8; LINE_CAPACITY],
) -> io::Result<usize> {
    let mut start = 0;
    let mut cursor = 0;
    loop {
        let scan_end = probe.len().min(start + LINE_CAPACITY);
        if let Some(end) = probe[cursor..scan_end]
            .iter()
            .position(|&byte| byte == b'\n')
        {
            let end = cursor + end + 1;
            let line = &probe[start..end];
            if start == 0 && !METHODS.iter().any(|method| line.starts_with(method)) {
                return Err(invalid_data(format!(
                    "invalid method or garbage: {}",
                    String::from_utf8_lossy(line).trim()
                )));
            }
            if matches!(line, b"\r\n" | b"\n") {
                return Ok(end);
            }
            start = end;
            cursor = end;
            continue;
        }
        if scan_end - start == LINE_CAPACITY {
            // The Go reader consumes the incomplete fragment returned by ReadSlice on error.
            probe.drain(start..scan_end);
            return Err(invalid_data("bufio: buffer full"));
        }

        cursor = scan_end;
        let n = io
            .read(chunk)
            .await
            .and_then(|n| {
                if n == 0 {
                    Err(io::Error::new(io::ErrorKind::UnexpectedEof, "EOF"))
                } else {
                    Ok(n)
                }
            })
            .inspect_err(|_| probe.truncate(start))?;
        probe.extend_from_slice(&chunk[..n]);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn emits_the_pinned_go_upload_and_upgrade_headers() {
        let host = "[2001:db8::1]:8443";
        let root = validate_legacy_path_root("  /A1_test-/  ").unwrap();

        // Go's WriteRandomRequestHeaderWithPathRoot with its math/rand source seeded with 0.
        let upload = Header {
            path: HTTPMASK_COVER_PATHS[4],
            user_agent: USER_AGENTS[3],
            accept: ACCEPTS[0],
            language: LANGUAGES[2],
            encoding: ENCODINGS[2],
            template: Template::Upload {
                content_type: CONTENT_TYPES[0],
                content_length: 9430165,
                requested_with: true,
                referer: true,
            },
        };
        assert_eq!(
            upload.encode(host, root),
            concat!(
                "POST /A1_test-/feed/update HTTP/1.1\r\n",
                "Host: [2001:db8::1]:8443\r\n",
                "User-Agent: Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.2 Safari/605.1.15\r\n",
                "Accept: text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,*/*;q=0.8\r\n",
                "Accept-Language: zh-CN,zh;q=0.9,en-US;q=0.8,en;q=0.7\r\n",
                "Accept-Encoding: br, gzip, deflate\r\n",
                "Connection: keep-alive\r\nCache-Control: no-cache\r\nPragma: no-cache\r\n",
                "Content-Type: application/octet-stream\r\nContent-Length: 9430165\r\n",
                "X-Requested-With: XMLHttpRequest\r\nReferer: https://2001:db8::1/\r\n\r\n",
            ),
        );
        // The same Go writer seeded with 13 draws the WebSocket-shaped mask.
        let key = base64::engine::general_purpose::STANDARD
            .decode("6wYfCSc4FMDzbusUNMR/Lw==")
            .unwrap();
        let upgrade = Header {
            path: HTTPMASK_COVER_PATHS[2],
            user_agent: USER_AGENTS[0],
            accept: ACCEPTS[1],
            language: LANGUAGES[2],
            encoding: ENCODINGS[0],
            template: Template::WebSocket(key.try_into().unwrap()),
        };
        assert_eq!(
            upgrade.encode(host, root),
            concat!(
                "GET /A1_test-/uploads/raw HTTP/1.1\r\n",
                "Host: [2001:db8::1]:8443\r\n",
                "User-Agent: Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36\r\n",
                "Accept: application/json, text/plain, */*\r\n",
                "Accept-Language: zh-CN,zh;q=0.9,en-US;q=0.8,en;q=0.7\r\n",
                "Accept-Encoding: gzip, deflate, br\r\n",
                "Connection: keep-alive\r\nCache-Control: no-cache\r\nPragma: no-cache\r\n",
                "Upgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Version: 13\r\n",
                "Sec-WebSocket-Key: 6wYfCSc4FMDzbusUNMR/Lw==\r\nOrigin: https://2001:db8::1\r\n\r\n",
            ),
        );
    }

    #[test]
    fn uses_the_reference_single_segment_and_origin_host_rules() {
        for (input, expected) in [("", ""), (" \t\n", ""), (" //abc_9-// ", "abc_9-")] {
            assert_eq!(validate_legacy_path_root(input).unwrap(), expected);
        }
        for input in ["/", "//", "a/b", "a//b"] {
            assert_eq!(
                validate_legacy_path_root(input).unwrap_err().to_string(),
                "invalid http-mask-path-root: must be a single path segment",
            );
        }
        for (input, first_bad_byte) in [("a.b", "'.'"), ("a%20b", "'%'"), ("é", "'Ã'")] {
            assert_eq!(
                validate_legacy_path_root(input).unwrap_err().to_string(),
                format!("invalid http-mask-path-root: contains invalid character {first_bad_byte}"),
            );
        }
        for (input, expected) in [
            ("example.com:443", "example.com"),
            ("1.2.3.4:443", "1.2.3.4"),
            ("[fe80::1%en0]:8443", "fe80::1%en0"),
            ("2001:db8::1", "2001:db8::1"),
            (":443", ":443"),
        ] {
            assert_eq!(trim_port_for_host(input), expected);
        }
    }

    #[tokio::test]
    async fn recognizes_the_same_methods_and_preserves_read_ahead() {
        for (wire, consumed) in [
            (
                "POST /mask HTTP/1.1\r\nContent-Length: 8192\r\n\r\npayload",
                45,
            ),
            ("GET /mask HTTP/1.1\nX: y\n\npayload", 25),
            ("HEAD dummy\n\npayload", 12),
            ("PUT dummy\n\npayload", 11),
            ("OPTIONS dummy\n\npayload", 15),
            ("PATCH dummy\n\npayload", 13),
            ("DELETE dummy\n\npayload", 14),
            ("CONNECT /mask HTTP/1.1\r\n\r\npayload", 0),
            ("GET", 0),
        ] {
            let mut io = wire.as_bytes();
            let mut probe = Vec::new();
            assert_eq!(read_header(&mut io, &mut probe).await.unwrap(), consumed);
            assert_eq!([probe.as_slice(), io].concat(), wire.as_bytes());
        }

        let full_line = format!("GET /mask HTTP/1.1\r\nX: {}\n\npayload", "a".repeat(4092));
        let mut io = full_line.as_bytes();
        let mut probe = Vec::new();
        assert_eq!(read_header(&mut io, &mut probe).await.unwrap(), 4117);
        assert_eq!([probe.as_slice(), io].concat(), full_line.as_bytes());
    }
}
