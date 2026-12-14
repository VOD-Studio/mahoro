//! Extensions specific to the HTTP/2 protocol.

use crate::hpack::BytesStr;

use bytes::Bytes;
use std::fmt;
use std::net::Ipv6Addr;
use std::sync::Arc;

/// Emit one fixed compatibility header on an opted-in HTTP/2 response.
///
/// This reproduces two Go handler responses. No caller-supplied header
/// values are exempt from HTTP/2 validation.
#[derive(Clone, Copy, Debug)]
pub enum GoResponseHeader {
    /// `TE: trailers` for a successful Gun stream.
    GunTrailers,
    /// `Upgrade: websocket` on a WebSocket handler's unsupported-hijack reply.
    WebSocketUpgrade,
}

/// Registers a callback for when the request's END_STREAM has reached the
/// underlying transport and flushing has succeeded.
///
/// The callback should perform only a short notification. A request aborted
/// before its final frame is flushed does not trigger it.
pub fn on_request_flushed<B, F>(request: &mut http::Request<B>, callback: F)
where
    F: Fn() + Send + Sync + 'static,
{
    request
        .extensions_mut()
        .insert(OnRequestFlushed(Arc::new(callback)));
}

#[derive(Clone)]
pub(crate) struct OnRequestFlushed(Arc<dyn Fn() + Send + Sync>);

impl OnRequestFlushed {
    pub(crate) fn notify(self) {
        (self.0)();
    }
}

impl fmt::Debug for OnRequestFlushed {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OnRequestFlushed").finish_non_exhaustive()
    }
}

/// Use the URI as the sole authority on an HTTP/2 request.
///
/// Insert this in a request's extensions when its Host header is only intended
/// for an HTTP/1 connection selected by ALPN.
#[derive(Clone, Copy, Debug)]
pub struct OmitHost;

/// An explicit outgoing `:authority` for a request other than CONNECT.
#[derive(Clone, Debug)]
pub struct RequestAuthority(Option<BytesStr>);

impl RequestAuthority {
    /// Accepts only bytes in the HTTP Host character set.
    pub fn new(authority: &str) -> Option<Self> {
        if authority.is_empty()
            || !authority
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || b"!$%&'()*+,-.:;=[]_~".contains(&byte))
        {
            return None;
        }
        Some(Self(Some(BytesStr::from(authority))))
    }

    /// Rejects an HTTP/2 request before encoding its headers.
    pub fn reject() -> Self {
        Self(None)
    }

    pub(crate) fn into_inner(self) -> Option<BytesStr> {
        self.0
    }
}

/// An outgoing query override for an origin or absolute request target.
///
/// The query excludes its initial question mark. It may contain byte values
/// that the HTTP URI type cannot represent. ASCII control bytes and the
/// fragment separator are rejected. Use this only when reproducing a peer's
/// query bytes exactly is required.
#[derive(Clone)]
pub struct RawQuery(Bytes);

impl RawQuery {
    /// Validates an outgoing raw query before attaching it to a request.
    pub fn new(query: Bytes) -> Option<Self> {
        if query
            .iter()
            .any(|byte| byte.is_ascii_control() || *byte == b'#')
        {
            return None;
        }
        Some(Self(query))
    }

    pub(crate) fn as_bytes(&self) -> &[u8] {
        &self.0
    }
}

impl fmt::Debug for RawQuery {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RawQuery").finish_non_exhaustive()
    }
}

/// A compatibility override for the `:authority` pseudo-header of a plain CONNECT.
#[derive(Clone, Debug)]
pub struct ConnectAuthority(BytesStr);

impl ConnectAuthority {
    /// Accepts an IPv6 address, optionally with brackets or a scope, and a decimal port.
    ///
    /// The final colon separates the port text from the literal. The original
    /// spelling is kept when the CONNECT request is encoded.
    pub fn ipv6(authority: &str) -> Option<Self> {
        let (literal, port) = authority.rsplit_once(':')?;
        let literal = literal
            .strip_prefix('[')
            .and_then(|literal| literal.strip_suffix(']'))
            .unwrap_or(literal);
        let (address, zone) = literal
            .split_once('%')
            .map_or((literal, None), |(address, zone)| (address, Some(zone)));
        address.parse::<Ipv6Addr>().ok()?;
        if port.is_empty() || !port.bytes().all(|digit| digit.is_ascii_digit()) {
            return None;
        }
        if let Some(zone) = zone {
            if zone.is_empty()
                || !zone.bytes().all(|byte| {
                    byte.is_ascii_alphanumeric() || b"!$%&()*+,-.:;='[]_~".contains(&byte)
                })
            {
                return None;
            }
        }
        Some(Self(BytesStr::from(authority)))
    }

    pub(crate) fn into_inner(self) -> BytesStr {
        self.0
    }
}

/// Represents the `:protocol` pseudo-header used by
/// the [Extended CONNECT Protocol].
///
/// [Extended CONNECT Protocol]: https://datatracker.ietf.org/doc/html/rfc8441#section-4
#[derive(Clone, Eq, PartialEq)]
pub struct Protocol {
    value: BytesStr,
}

impl Protocol {
    /// Converts a static string to a protocol name.
    pub const fn from_static(value: &'static str) -> Self {
        Self {
            value: BytesStr::from_static(value),
        }
    }

    /// Returns a str representation of the header.
    pub fn as_str(&self) -> &str {
        self.value.as_str()
    }

    pub(crate) fn try_from(bytes: Bytes) -> Result<Self, std::str::Utf8Error> {
        Ok(Self {
            value: BytesStr::try_from(bytes)?,
        })
    }
}

impl<'a> From<&'a str> for Protocol {
    fn from(value: &'a str) -> Self {
        Self {
            value: BytesStr::from(value),
        }
    }
}

impl AsRef<[u8]> for Protocol {
    fn as_ref(&self) -> &[u8] {
        self.value.as_ref()
    }
}

impl fmt::Debug for Protocol {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        self.value.fmt(f)
    }
}
