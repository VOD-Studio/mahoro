use std::borrow::Cow;
use std::io;

use bytes::Bytes;
use http::header::{AUTHORIZATION, HOST, REFERER};
use http::uri::{PathAndQuery, Scheme};
use http::{HeaderMap, HeaderValue, Method, Request, StatusCode, Uri};
use percent_encoding::percent_decode;

use super::super::authority::{http1_host, lookup_host, punycode_host, url_authority};
use super::super::proxy_tunnel::basic_authorization;
use super::super::{valid_request_authority, valid_url_escapes};
use super::origin::Origin;

const MAX_REQUESTS: usize = 10;

pub(super) struct Redirect {
    pub origin: Origin,
    pub uri: Uri,
    pub method: Method,
    pub include_body: bool,
    host_override: Option<HeaderValue>,
    url_authority: String,
    empty_url_path: bool,
    raw_query: Option<Bytes>,
    authorization: Option<HeaderValue>,
    referer: Option<HeaderValue>,
    fragment: Option<String>,
    requests: usize,
}

impl Redirect {
    pub fn new(
        origin: Origin,
        uri: Uri,
        method: Method,
        authority: &str,
        host_override: HeaderValue,
    ) -> io::Result<Self> {
        let host_override =
            (host_override != authority_header(authority)?).then_some(host_override);
        Ok(Self {
            origin,
            uri,
            method,
            include_body: true,
            host_override,
            url_authority: authority.to_owned(),
            empty_url_path: false,
            raw_query: None,
            authorization: None,
            referer: None,
            fragment: None,
            requests: 1,
        })
    }

    pub fn set_headers(&self, headers: &mut HeaderMap) -> io::Result<Option<HeaderValue>> {
        let host = match &self.host_override {
            Some(value) => value.clone(),
            None => authority_header(&self.url_authority)?,
        };
        let http1_host = http1_host(host.to_str().map_err(io::Error::other)?);
        let header = match &http1_host {
            Some(value) => HeaderValue::from_str(value).map_err(io::Error::other)?,
            None => HeaderValue::from_static(""),
        };
        headers.insert(HOST, header);
        if let Some(authorization) = &self.authorization {
            headers.insert(AUTHORIZATION, authorization.clone());
        }
        if let Some(referer) = &self.referer {
            headers.insert(REFERER, referer.clone());
        }
        Ok(http1_host.is_some().then_some(host))
    }

    pub fn set_wire_query<B>(&self, request: &mut Request<B>) -> io::Result<()> {
        if let Some(raw) = &self.raw_query {
            let h1 = hyper::ext::RawQuery::new(raw.clone()).ok_or_else(invalid_location)?;
            let h2 = h2::ext::RawQuery::new(raw.clone()).ok_or_else(invalid_location)?;
            request.extensions_mut().insert(h1);
            request.extensions_mut().insert(h2);
        }
        Ok(())
    }

    fn query(&self) -> Option<&[u8]> {
        self.raw_query
            .as_deref()
            .or_else(|| self.uri.query().map(str::as_bytes))
    }

    pub fn follow(
        &mut self,
        status: StatusCode,
        location: Option<&HeaderValue>,
    ) -> io::Result<bool> {
        if !matches!(status.as_u16(), 301 | 302 | 303 | 307 | 308) {
            return Ok(false);
        }
        let Some(location) = location.filter(|location| !location.is_empty()) else {
            return Ok(false);
        };
        if self.requests >= MAX_REQUESTS {
            return Err(io::Error::other("stopped after 10 redirects"));
        }
        let reference = Reference::parse(location.as_bytes())?;
        let Resolved {
            origin,
            uri,
            empty_url_path,
            raw_query,
        } = reference.resolve(self)?;
        self.referer =
            if self.uri.scheme() == Some(&Scheme::HTTPS) && uri.scheme() == Some(&Scheme::HTTP) {
                None
            } else {
                let scheme = self.uri.scheme_str().ok_or_else(invalid_location)?;
                let path = if self.empty_url_path {
                    ""
                } else {
                    self.uri.path()
                };
                let mut referer = format!("{scheme}://{}{path}", self.url_authority).into_bytes();
                if let Some(query) = self.query() {
                    referer.push(b'?');
                    referer.extend_from_slice(query);
                }
                if let Some(fragment) = &self.fragment {
                    referer.push(b'#');
                    referer.extend_from_slice(fragment.as_bytes());
                }
                Some(HeaderValue::from_bytes(&referer).map_err(io::Error::other)?)
            };
        if reference.scheme.is_some()
            || self.host_override.as_ref().is_some_and(|host| {
                percent_decode(self.url_authority.as_bytes()).eq(host.as_bytes().iter().copied())
            })
        {
            self.host_override = None;
        }
        if let Some(authority) = reference
            .authority
            .filter(|authority| !authority.is_empty())
        {
            self.url_authority = escaped_authority(authority, false)?;
            self.authorization = reference
                .userinfo
                .map(|user| {
                    let (username, password) = split(user, b':');
                    let value = basic_authorization(
                        &percent_decode(username).collect::<Vec<_>>(),
                        &percent_decode(password.unwrap_or_default()).collect::<Vec<_>>(),
                    );
                    let mut value = HeaderValue::from_str(&value).map_err(io::Error::other)?;
                    value.set_sensitive(true);
                    Ok::<_, io::Error>(value)
                })
                .transpose()?;
        }
        if reference.fragment.is_some()
            || reference.scheme.is_some()
            || reference.authority.is_some()
            || !reference.path.is_empty()
            || reference.query.is_some()
        {
            self.fragment = reference
                .fragment
                .map(|raw| escaped_component(raw, true).into_owned());
        }
        if matches!(status.as_u16(), 301..=303) {
            if self.method != Method::HEAD {
                self.method = Method::GET;
            }
            self.include_body = false;
        }
        self.origin = origin;
        self.uri = uri;
        self.empty_url_path = empty_url_path;
        self.raw_query = raw_query;
        self.requests += 1;
        Ok(true)
    }
}

struct Resolved {
    origin: Origin,
    uri: Uri,
    empty_url_path: bool,
    raw_query: Option<Bytes>,
}

struct Reference<'a> {
    scheme: Option<Scheme>,
    authority: Option<&'a [u8]>,
    userinfo: Option<&'a [u8]>,
    path: &'a [u8],
    query: Option<&'a [u8]>,
    fragment: Option<&'a [u8]>,
}

impl<'a> Reference<'a> {
    fn parse(location: &'a [u8]) -> io::Result<Self> {
        let (reference, fragment) = split(location, b'#');
        if reference.iter().any(u8::is_ascii_control)
            || fragment.is_some_and(|fragment| {
                fragment
                    .iter()
                    .any(|&byte| byte.is_ascii_control() && byte != b'\t')
            })
        {
            return Err(invalid_location());
        }
        let fragment = fragment.filter(|fragment| !fragment.is_empty());
        let (mut path, query) = split(reference, b'?');
        let mut scheme = None;
        let (first, _) = split(path, b'/');
        if let (name, Some(_)) = split(first, b':') {
            scheme = Some(if name.eq_ignore_ascii_case(b"http") {
                Scheme::HTTP
            } else if name.eq_ignore_ascii_case(b"https") {
                Scheme::HTTPS
            } else {
                return Err(invalid_location());
            });
            path = &path[name.len() + 1..];
        }
        let (authority, userinfo) = if let Some(rest) = path
            .strip_prefix(b"//")
            .filter(|_| scheme.is_some() || !path.starts_with(b"///"))
        {
            let end = rest
                .iter()
                .position(|&byte| byte == b'/')
                .unwrap_or(rest.len());
            let raw = &rest[..end];
            if !valid_request_authority(raw) {
                return Err(invalid_location());
            }
            path = &rest[end..];
            let mut parts = raw.rsplitn(2, |&byte| byte == b'@');
            (parts.next(), parts.next())
        } else {
            if scheme.is_some() {
                return Err(invalid_location());
            }
            (None, None)
        };
        if !valid_url_escapes(path) || fragment.is_some_and(|value| !valid_url_escapes(value)) {
            return Err(invalid_location());
        }
        Ok(Self {
            scheme,
            authority,
            userinfo,
            path,
            query,
            fragment,
        })
    }

    fn resolve(&self, base: &Redirect) -> io::Result<Resolved> {
        let new_origin =
            self.scheme.is_some() || self.authority.is_some_and(|host| !host.is_empty());
        let origin = if new_origin {
            let authority = escaped_authority(
                self.authority
                    .filter(|host| !host.is_empty())
                    .ok_or_else(invalid_location)?,
                true,
            )?;
            let scheme = self.scheme.as_ref().unwrap_or(&base.origin.scheme).clone();
            Origin::new(scheme, &authority)?
        } else {
            base.origin.clone()
        };
        let old_path = if new_origin || base.empty_url_path {
            ""
        } else {
            base.uri.path()
        };
        let path = resolve_path(old_path, &escaped_component(self.path, false));
        let empty_url_path = path.is_empty();
        let path = if empty_url_path { "/" } else { &path };
        let query = self.query.or_else(|| {
            (!new_origin && self.path.is_empty())
                .then(|| base.query().filter(|query| !query.is_empty()))
                .flatten()
        });
        let path_with_query = query
            .and_then(|raw| str::from_utf8(raw).ok())
            .and_then(|query| format!("{path}?{query}").parse::<PathAndQuery>().ok());
        let raw_query = if path_with_query.is_none() {
            query.map(Bytes::copy_from_slice)
        } else {
            None
        };
        let path_and_query = path_with_query.map_or_else(|| path.parse(), Ok);
        let uri = origin.uri(path_and_query.map_err(io::Error::other)?)?;
        Ok(Resolved {
            origin,
            uri,
            empty_url_path,
            raw_query,
        })
    }
}

fn split(bytes: &[u8], delimiter: u8) -> (&[u8], Option<&[u8]>) {
    bytes
        .iter()
        .position(|&byte| byte == delimiter)
        .map_or((bytes, None), |index| {
            (&bytes[..index], Some(&bytes[index + 1..]))
        })
}

fn escaped_component(raw: &[u8], fragment: bool) -> Cow<'_, str> {
    let default_safe = |byte: &u8| {
        byte.is_ascii_alphanumeric()
            || b"-_.~$&+,/:;=@".contains(byte)
            || (fragment && b"?!()*".contains(byte))
    };
    if raw
        .iter()
        .all(|byte| default_safe(byte) || b"!'()*[]%".contains(byte))
        && let Ok(encoded) = str::from_utf8(raw)
    {
        return Cow::Borrowed(encoded);
    }
    // Like Go's EscapedPath/EscapedFragment, rebuild the entire component
    // from decoded bytes when the supplied encoded form contains raw bytes.
    Cow::Owned(encode_bytes(percent_decode(raw), default_safe))
}

fn encode_bytes(bytes: impl Iterator<Item = u8>, safe: impl Fn(&u8) -> bool) -> String {
    use std::fmt::Write as _;
    let mut out = String::with_capacity(bytes.size_hint().0);
    for byte in bytes {
        if safe(&byte) {
            out.push(char::from(byte));
        } else {
            let _ = write!(out, "%{byte:02X}");
        }
    }
    out
}

fn escaped_authority(raw: &[u8], canonical: bool) -> io::Result<String> {
    if raw.is_ascii() && !raw.contains(&b'%') {
        return Ok(String::from_utf8_lossy(raw).into_owned());
    }
    let decoded = percent_decode(raw)
        .decode_utf8()
        .map_err(io::Error::other)?;
    if decoded.starts_with('[') {
        let end = decoded.rfind(']').ok_or_else(invalid_location)?;
        return url_authority(
            &decoded[1..end],
            decoded[end + 1..].strip_prefix(':').unwrap_or_default(),
        );
    }
    let (name, port) = decoded.rsplit_once(':').unwrap_or((&decoded, ""));
    if canonical {
        url_authority(&lookup_host(name), port)
    } else {
        url_authority(name, port)
    }
}

fn authority_header(authority: &str) -> io::Result<HeaderValue> {
    let host = percent_decode(authority.as_bytes())
        .decode_utf8()
        .map_err(io::Error::other)?;
    HeaderValue::from_str(&punycode_host(&host)?).map_err(io::Error::other)
}

fn resolve_path(base: &str, reference: &str) -> String {
    let full = if reference.is_empty() {
        Cow::Borrowed(base)
    } else if reference.starts_with('/') {
        Cow::Borrowed(reference)
    } else {
        let directory = base.rfind('/').map_or("", |index| &base[..=index]);
        Cow::Owned(format!("{directory}{reference}"))
    };
    if full.is_empty() {
        return String::new();
    }

    let mut resolved = String::with_capacity(full.len() + 1);
    resolved.push('/');
    let mut first = true;
    for segment in full.split('/') {
        match segment {
            "." => first = false,
            ".." => {
                let end = resolved[1..].rfind('/').map_or(1, |offset| offset + 1);
                resolved.truncate(end);
                first = resolved.len() == 1;
            }
            _ => {
                if !first {
                    resolved.push('/');
                }
                resolved.push_str(segment);
                first = false;
            }
        }
    }
    if matches!(full.rsplit('/').next(), Some("." | "..")) {
        resolved.push('/');
    }
    if resolved.starts_with("//") {
        resolved.remove(0);
    }
    resolved
}

fn invalid_location() -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidInput,
        "invalid HTTPMask redirect location",
    )
}

#[cfg(test)]
fn test_redirect(
    uri: Uri,
    method: Method,
    url_authority: &str,
    host: HeaderValue,
) -> io::Result<Redirect> {
    let origin = Origin::new(
        uri.scheme().unwrap().clone(),
        uri.authority().unwrap().as_str(),
    )?;
    Redirect::new(origin, uri, method, url_authority, host)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn preserves_go_path_encoding_and_relative_host_override() {
        let mut redirect = test_redirect(
            "http://cover.test:80/mask/session?ed=abc".parse().unwrap(),
            Method::GET,
            "cover.test:80",
            HeaderValue::from_static("cover.test"),
        )
        .unwrap();
        redirect
            .follow(
                StatusCode::FOUND,
                Some(&HeaderValue::from_static("./stage/../%2e/next")),
            )
            .unwrap();
        assert_eq!(
            redirect.uri.to_string(),
            "http://cover.test:80/mask/%2e/next"
        );
        let mut headers = HeaderMap::new();
        redirect.set_headers(&mut headers).unwrap();
        assert_eq!(headers[HOST], "cover.test");
        assert_eq!(headers[REFERER], "http://cover.test:80/mask/session?ed=abc");
        redirect
            .follow(
                StatusCode::FOUND,
                Some(&HeaderValue::from_static("//other.test:80/next?#fragment")),
            )
            .unwrap();
        redirect.set_headers(&mut headers).unwrap();
        assert_eq!(redirect.uri.to_string(), "http://other.test:80/next?");
        assert_eq!(headers[HOST], "cover.test");
        redirect
            .follow(
                StatusCode::FOUND,
                Some(&HeaderValue::from_static("http://other.test:80/final")),
            )
            .unwrap();
        redirect.set_headers(&mut headers).unwrap();
        assert_eq!(headers[HOST], "other.test:80");
        assert_eq!(headers[REFERER], "http://other.test:80/next?#fragment");
    }

    #[test]
    fn reencodes_a_redirect_component_when_raw_characters_are_present() {
        assert_eq!(escaped_component(b"/%2f/[a] b", false), "///%5Ba%5D%20b");
        assert_eq!(escaped_component(b"/%2f/[a]", false), "/%2f/[a]");
        assert_eq!(escaped_component(b"x%2f/[' a]?", true), "x//%5B%27%20a%5D?");
    }

    #[test]
    fn carries_an_empty_url_path_and_original_utf8_query_in_the_referer() {
        let mut redirect = test_redirect(
            "http://cover.test:80/mask/session".parse().unwrap(),
            Method::GET,
            "cover.test:80",
            HeaderValue::from_static("cover.test"),
        )
        .unwrap();
        for location in ["http://other.test?#note", "?q=雪"] {
            let location = HeaderValue::from_bytes(location.as_bytes()).unwrap();
            assert!(redirect.follow(StatusCode::FOUND, Some(&location)).unwrap());
        }
        assert_eq!(redirect.uri.path(), "/");
        assert_eq!(redirect.uri.query(), Some("q=雪"));
        let mut headers = HeaderMap::new();
        redirect.set_headers(&mut headers).unwrap();
        assert_eq!(headers[REFERER], "http://other.test?#note");
        assert!(
            redirect
                .follow(StatusCode::FOUND, Some(&HeaderValue::from_static("#")))
                .unwrap()
        );
        redirect.set_headers(&mut headers).unwrap();
        assert_eq!(
            headers[REFERER].as_bytes(),
            "http://other.test?q=雪".as_bytes()
        );
        assert!(redirect.fragment.is_none());
    }

    #[test]
    fn does_not_inherit_an_empty_query_marker_on_a_fragment_redirect() {
        let mut redirect = test_redirect(
            "http://cover.test:80/mask/session".parse().unwrap(),
            Method::GET,
            "cover.test:80",
            HeaderValue::from_static("cover.test"),
        )
        .unwrap();
        for location in ["/step?", "#fragment"] {
            assert!(
                redirect
                    .follow(StatusCode::FOUND, Some(&HeaderValue::from_static(location)))
                    .unwrap()
            );
        }
        assert_eq!(redirect.uri.path(), "/step");
        assert_eq!(redirect.uri.query(), None);
        let mut headers = HeaderMap::new();
        redirect.set_headers(&mut headers).unwrap();
        assert_eq!(headers[REFERER], "http://cover.test:80/step?");
    }

    #[test]
    fn stops_overriding_host_once_the_url_has_the_same_name() {
        let mut redirect = test_redirect(
            "http://cover.test:80/mask/session".parse().unwrap(),
            Method::GET,
            "cover.test:80",
            HeaderValue::from_static("cover.test"),
        )
        .unwrap();
        for location in ["//cover.test/first", "//other.test/second"] {
            assert!(
                redirect
                    .follow(StatusCode::FOUND, Some(&HeaderValue::from_static(location)))
                    .unwrap()
            );
        }
        let mut headers = HeaderMap::new();
        redirect.set_headers(&mut headers).unwrap();
        assert_eq!(headers[HOST], "other.test");
    }

    #[test]
    fn writes_a_scoped_authority_only_in_http2() {
        let redirect = test_redirect(
            "https://[::1%25lo]:443/mask".parse().unwrap(),
            Method::GET,
            "[::1%25lo]:443",
            HeaderValue::from_static("[::1%lo]"),
        )
        .unwrap();
        let mut headers = HeaderMap::new();
        let authority = redirect.set_headers(&mut headers).unwrap().unwrap();
        assert_eq!(headers[HOST], "[::1]");
        assert_eq!(authority, "[::1%lo]");
        assert!(http::uri::Authority::try_from(authority.as_bytes()).is_ok());
    }

    #[test]
    fn applies_post_redirect_rules_and_scrubs_userinfo_from_referer() {
        let mut redirect = test_redirect(
            "https://secure.test:443/upload".parse().unwrap(),
            Method::POST,
            "secure.test:443",
            HeaderValue::from_static("secure.test"),
        )
        .unwrap();
        redirect
            .follow(
                StatusCode::TEMPORARY_REDIRECT,
                Some(&HeaderValue::from_static(
                    "https://alice:p%40ss@other.test/again",
                )),
            )
            .unwrap();
        let mut headers = HeaderMap::new();
        redirect.set_headers(&mut headers).unwrap();
        assert_eq!(redirect.method, Method::POST);
        assert!(redirect.include_body);
        assert_eq!(redirect.uri.to_string(), "https://other.test/again");
        assert_eq!(headers[AUTHORIZATION], "Basic YWxpY2U6cEBzcw==");
        redirect
            .follow(
                StatusCode::SEE_OTHER,
                Some(&HeaderValue::from_static("?step=2")),
            )
            .unwrap();
        let mut headers = HeaderMap::new();
        redirect.set_headers(&mut headers).unwrap();
        assert_eq!(redirect.method, Method::GET);
        assert!(!redirect.include_body);
        assert_eq!(headers[REFERER], "https://other.test/again");
        assert!(headers.contains_key(AUTHORIZATION));
        redirect
            .follow(
                StatusCode::PERMANENT_REDIRECT,
                Some(&HeaderValue::from_static("http://other.test/last")),
            )
            .unwrap();
        let mut headers = HeaderMap::new();
        redirect.set_headers(&mut headers).unwrap();
        assert_eq!(redirect.method, Method::GET);
        assert!(!redirect.include_body);
        assert!(!headers.contains_key(AUTHORIZATION));
        assert!(!headers.contains_key(REFERER));
    }

    #[test]
    fn ignores_missing_location_and_limits_loops() {
        let mut redirect = test_redirect(
            "http://loop.test/".parse().unwrap(),
            Method::HEAD,
            "loop.test",
            HeaderValue::from_static("loop.test"),
        )
        .unwrap();
        assert!(!redirect.follow(StatusCode::FOUND, None).unwrap());
        let location = HeaderValue::from_static("/");
        for _ in 1..10 {
            assert!(
                redirect
                    .follow(StatusCode::MOVED_PERMANENTLY, Some(&location))
                    .unwrap()
            );
        }
        assert_eq!(redirect.method, Method::HEAD);
        assert_eq!(
            redirect
                .follow(StatusCode::FOUND, Some(&location))
                .unwrap_err()
                .to_string(),
            "stopped after 10 redirects"
        );
    }
}

#[cfg(test)]
mod raw_query_tests;
