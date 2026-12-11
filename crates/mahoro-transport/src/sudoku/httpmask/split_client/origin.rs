use std::io;
use std::sync::Arc;

use http::Uri;
use http::uri::{Authority, PathAndQuery, Scheme};

use super::super::valid_request_authority;

/// A logical HTTP client route, whose authority may use Go's URL grammar.
#[derive(Clone, PartialEq, Eq)]
pub(super) struct Origin {
    pub scheme: Scheme,
    pub authority: Arc<str>,
    transport_authority: Authority,
}

impl Origin {
    pub fn new(scheme: Scheme, authority: &str) -> io::Result<Self> {
        let transport_authority = match authority.parse() {
            Ok(authority) => authority,
            Err(_)
                if authority.contains(['%', '<', '>', '"'])
                    && !authority.contains('@')
                    && valid_request_authority(authority.as_bytes()) =>
            {
                // Hyper's request URI needs a representable authority. Each route
                // has its own pool, and wire names and dialing use the logical origin.
                Authority::from_static("sudoku.invalid")
            }
            Err(error) => return Err(io::Error::new(io::ErrorKind::InvalidInput, error)),
        };
        Ok(Self {
            scheme,
            authority: Arc::from(authority),
            transport_authority,
        })
    }

    pub fn uri(&self, path: PathAndQuery) -> io::Result<Uri> {
        Uri::builder()
            .scheme(self.scheme.clone())
            .authority(self.transport_authority.clone())
            .path_and_query(path)
            .build()
            .map_err(io::Error::other)
    }
}
