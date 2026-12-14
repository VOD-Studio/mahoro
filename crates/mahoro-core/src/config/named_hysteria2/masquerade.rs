//! Listener-time parsing of Hysteria 2 masquerade URLs. net/url accepts
//! relative and opaque references, and validates escapes before scheme dispatch.

use std::path::PathBuf;

use super::Hysteria2Masquerade;
use mahoro_common::go_url;

pub(super) fn parse(raw: &str) -> Result<Option<Hysteria2Masquerade>, String> {
    if raw.is_empty() {
        return Ok(None);
    }
    let url = go_url::parse(raw).map_err(|reason| format!("parse masquerade URL: {reason}"))?;
    let scheme = url.scheme;
    match scheme.as_str() {
        "file" => Ok(Some(Hysteria2Masquerade::Files(file_path(url.path)))),
        "http" | "https" => {
            // Go accepts an absent authority or a port outside the TCP range.
            // Such targets fail on the request with 502, without blocking startup.
            let upstream = if url.host.is_empty() {
                None
            } else {
                url::Url::parse(raw).ok()
            };
            Ok(Some(Hysteria2Masquerade::Upstream(upstream)))
        }
        _ => Err(format!("unknown masquerade URL scheme: {scheme}")),
    }
}

fn file_path(path: &str) -> PathBuf {
    let decoded = percent_encoding::percent_decode_str(path);
    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStringExt;
        PathBuf::from(std::ffi::OsString::from_vec(decoded.collect()))
    }
    #[cfg(not(unix))]
    {
        PathBuf::from(decoded.decode_utf8_lossy().as_ref())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn url_validation_precedes_scheme_dispatch_and_keeps_raw_query_escapes() {
        for (raw, reason) in [
            ("relative", "unknown masquerade URL scheme: "),
            ("ftp://localhost", "unknown masquerade URL scheme: ftp"),
            (
                "file:///tmp/%zz",
                r#"parse masquerade URL: parse "file:///tmp/%zz": invalid URL escape "%zz""#,
            ),
            (
                "http://host:x#fragment",
                r#"parse masquerade URL: parse "http://host:x": invalid port ":x" after host"#,
            ),
            (
                "http://[::1]/#%xx",
                r#"parse masquerade URL: parse "http://[::1]/#%xx": invalid URL escape "%xx""#,
            ),
        ] {
            assert_eq!(parse(raw).err().as_deref(), Some(reason), "{raw}");
        }
        assert!(matches!(
            parse("https:///missing"),
            Ok(Some(Hysteria2Masquerade::Upstream(None)))
        ));
        assert!(matches!(
            parse("http://host:99999"),
            Ok(Some(Hysteria2Masquerade::Upstream(None)))
        ));
        assert!(
            matches!(parse("https://[::1]/p?q=%zz"), Ok(Some(Hysteria2Masquerade::Upstream(Some(url)))) if url.query()==Some("q=%zz"))
        );
        assert!(
            matches!(parse("file://host/tmp/a%20b"), Ok(Some(Hysteria2Masquerade::Files(path))) if path == std::path::Path::new("/tmp/a b"))
        );
    }
}
