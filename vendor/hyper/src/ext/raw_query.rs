use std::fmt;

use bytes::Bytes;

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
