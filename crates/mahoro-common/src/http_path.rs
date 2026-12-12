//! Encoding for paths constructed from Go's decoded URL.Path.

use percent_encoding::{AsciiSet, NON_ALPHANUMERIC, PercentEncode, percent_encode};

// Go's url.URL.Path treats percent signs and question marks as path data.
const PATH_ESCAPE: &AsciiSet = &NON_ALPHANUMERIC
    .remove(b'-')
    .remove(b'_')
    .remove(b'.')
    .remove(b'~')
    .remove(b'$')
    .remove(b'&')
    .remove(b'+')
    .remove(b',')
    .remove(b'/')
    .remove(b':')
    .remove(b';')
    .remove(b'=')
    .remove(b'@');

/// Escapes a decoded URI path the way Go's URL does when RawPath is absent.
#[must_use]
pub fn escape_path(path: &[u8]) -> PercentEncode<'_> {
    percent_encode(path, PATH_ESCAPE)
}
