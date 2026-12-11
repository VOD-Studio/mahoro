use bytes::Bytes;

/// An explicit authority for an outgoing HTTP/1 absolute-form request target.
#[derive(Clone, Debug)]
pub struct ProxyAuthority(Option<Bytes>);

impl ProxyAuthority {
    /// Rejects separators and bytes outside the HTTP Host character set.
    pub fn new(authority: Bytes) -> Option<Self> {
        if authority.is_empty()
            || !authority
                .iter()
                .all(|byte| byte.is_ascii_alphanumeric() || b"!$%&'()*+,-.:;=[]_~".contains(byte))
        {
            return None;
        }
        Some(Self(Some(authority)))
    }

    /// Rejects the absolute-form request before emitting bytes to the proxy.
    pub fn reject() -> Self {
        Self(None)
    }

    pub(crate) fn as_bytes(&self) -> Option<&[u8]> {
        self.0.as_deref()
    }
}
