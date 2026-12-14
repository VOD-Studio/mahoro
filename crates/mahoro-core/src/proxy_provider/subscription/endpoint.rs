//! Preserve the authority text that Go hands to the weak proxy decoder.

use std::borrow::Cow;

use percent_encoding::{percent_decode_str, percent_encode};
use url::Url;

use super::{USER_INFO, parse_uri, unescape, valid_url_escapes};

pub(super) struct Endpoint<'a> {
    pub link: Url,
    pub server: Cow<'a, str>,
    pub port: &'a str,
    pub username: &'a str,
    pub password: Option<&'a str>,
}

impl<'a> Endpoint<'a> {
    pub fn parse(body: &'a str) -> Option<Self> {
        let (authority, suffix) = body.split_at(body.find(['/', '?', '#']).unwrap_or(body.len()));
        let (userinfo, remote) = authority.rsplit_once('@').unwrap_or(("", authority));
        if !valid_url_escapes(userinfo)
            || !userinfo
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"-._:~!$&'()*+,;=%@".contains(&b))
        {
            return None;
        }
        let (username, password) = userinfo
            .split_once(':')
            .map_or((userinfo, None), |(user, password)| (user, Some(password)));
        let (host, port) = if remote.ends_with(']') {
            (remote, "")
        } else {
            remote.rsplit_once(':').unwrap_or((remote, ""))
        };
        if !port.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }

        // url::Url normalizes IPv6, rejects zone identifiers and narrows ports
        // to u16. Go leaves these spellings intact until adapter decoding.
        let (link, server) = match host.strip_prefix('[') {
            Some(bracketed) => {
                let server = bracketed.strip_suffix(']')?;
                let address = server.split_once("%25").map_or(server, |(ip, _)| ip);
                if !valid_url_escapes(server) {
                    return None;
                }
                (parse_uri(&format!("[{address}]{suffix}"))?, server)
            }
            None => (parse_uri(&format!("{host}{suffix}"))?, host),
        };
        Some(Self {
            link,
            server: unescape(server),
            port,
            username,
            password,
        })
    }

    pub fn encoded_userinfo(&self) -> String {
        let encode = |part| {
            let bytes = percent_decode_str(part).collect::<Vec<_>>();
            percent_encode(&bytes, USER_INFO).to_string()
        };
        let mut result = encode(self.username);
        if let Some(password) = self.password {
            result.push(':');
            result.push_str(&encode(password));
        }
        result
    }
}
