use std::io;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;

use super::auth::decode_base64;
use super::http::invalid_http;

const UPLOAD_SEQUENCE: &str = "upload-seq";

pub(super) struct Authorization<'a> {
    pub token: &'a str,
    pub early: Vec<u8>,
}

pub(super) fn response_body(token: &str, early: &[u8]) -> String {
    let mut body = String::from("token=");
    body.push_str(token.trim_end_matches(['\r', '\n']));
    if !early.is_empty() {
        body.push_str("\ned=");
        URL_SAFE_NO_PAD.encode_string(early, &mut body);
    }
    body.push_str("\ncap=");
    body.push_str(UPLOAD_SEQUENCE);
    body
}

pub(super) fn parse_response(body: &str) -> io::Result<Authorization<'_>> {
    let body = body.trim();
    let (_, token) = body
        .split_once("token=")
        .ok_or_else(|| invalid_http("missing token"))?;
    let token = token
        .split(|ch: char| !(ch.is_ascii_alphanumeric() || ch == '-' || ch == '_'))
        .next()
        .filter(|token| !token.is_empty())
        .ok_or_else(|| invalid_http("empty token"))?;
    let early = match field(body, "ed=") {
        Some(early) => decode_base64(early).map_err(|error| {
            invalid_http(format!("decode early authorize payload failed: {error}"))
        })?,
        None => Vec::new(),
    };
    if field(body, "cap=") != Some(UPLOAD_SEQUENCE) {
        return Err(invalid_http(
            "server does not support HTTPMask v0.5 upload sequencing",
        ));
    }
    Ok(Authorization { token, early })
}

fn field<'a>(body: &'a str, prefix: &str) -> Option<&'a str> {
    body.lines()
        .find_map(|line| line.trim().strip_prefix(prefix).map(str::trim))
        .filter(|value| !value.is_empty())
}

#[cfg(test)]
mod tests {
    use super::{parse_response, response_body};

    #[test]
    fn token_body_carries_early_data_and_the_sequence_capability() {
        let body = response_body("session-A_123\r\n", b"early response");
        assert_eq!(
            body,
            "token=session-A_123\ned=ZWFybHkgcmVzcG9uc2U\ncap=upload-seq"
        );
        let parsed = parse_response(&body).unwrap();
        assert_eq!(parsed.token, "session-A_123");
        assert_eq!(parsed.early, b"early response");
        let body = response_body("session", &[]);
        assert_eq!(body, "token=session\ncap=upload-seq");
        assert!(parse_response(&body).unwrap().early.is_empty());
    }

    #[test]
    fn authorization_uses_the_first_field_and_requires_upload_sequencing() {
        let parsed =
            parse_response("cover token=a-b_9;unused\n ed= \ned=YQ\n cap= upload-seq ").unwrap();
        assert_eq!(parsed.token, "a-b_9");
        assert!(parsed.early.is_empty());
        for (body, message) in [
            ("cap=upload-seq", "missing token"),
            ("token=;invalid\ncap=upload-seq", "empty token"),
            ("token=x\ncap=none\ncap=upload-seq", "upload sequencing"),
            (
                "token=x\ned=YQ=\ncap=upload-seq",
                "decode early authorize payload",
            ),
        ] {
            assert!(
                matches!(parse_response(body), Err(error) if error.to_string().contains(message))
            );
        }
    }
}
