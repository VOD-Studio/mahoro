use std::borrow::Cow;

pub(crate) use mahoro_common::http_path::escape_path;

pub(crate) fn request_path(path: &str) -> Cow<'_, str> {
    match path {
        "" => "/".into(),
        "*" => "*".into(),
        path => escape_path(path.as_bytes()).into(),
    }
}
