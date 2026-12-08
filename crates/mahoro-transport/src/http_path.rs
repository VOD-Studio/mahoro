use std::borrow::Cow;

use percent_encoding::{AsciiSet, NON_ALPHANUMERIC, utf8_percent_encode};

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

pub(crate) fn request_path(path: &str) -> Cow<'_, str> {
    match path {
        "" => "/".into(),
        "*" => "*".into(),
        path => utf8_percent_encode(path, PATH_ESCAPE).into(),
    }
}
