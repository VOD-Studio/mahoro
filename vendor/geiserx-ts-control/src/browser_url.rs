use url::Url;

const MAX_BROWSER_URL_BYTES: usize = 8192;

fn valid_text(raw: &str) -> bool {
    raw.len() <= MAX_BROWSER_URL_BYTES
        && !raw
            .chars()
            .any(|c| c == '\\' || c.is_whitespace() || c.is_control())
        && raw.match_indices('%').all(|(i, _)| {
            raw.as_bytes()
                .get(i + 1..i + 3)
                .is_some_and(|digits| digits.iter().all(u8::is_ascii_hexdigit))
        })
}

fn valid_endpoint(url: &Url) -> bool {
    matches!(url.scheme(), "https" | "http")
        && url.username().is_empty()
        && url.password().is_none()
        && url.port() != Some(0)
        && match url.host() {
            Some(url::Host::Domain(domain)) => {
                domain.len() <= 253
                    && domain.split('.').all(|label| {
                        (1..=63).contains(&label.len())
                            && !label.starts_with('-')
                            && !label.ends_with('-')
                            && label
                                .bytes()
                                .all(|b| b.is_ascii_alphanumeric() || b == b'-')
                    })
            }
            Some(url::Host::Ipv4(_) | url::Host::Ipv6(_)) => true,
            None => false,
        }
}

/// 返回浏览器链接前再次核对当前控制端。仅官方控制端可跳到其他官方子域。
/// 此函数无法还原解析时丢弃的字符；控制端下发的原文必须先经过解析入口的检查。
pub fn valid_browser_url(control: &Url, target: &Url) -> bool {
    valid_endpoint(target) && valid_text(target.as_str()) && allowed_origin(control, target)
}

fn allowed_origin(control: &Url, target: &Url) -> bool {
    if !valid_endpoint(control) {
        return false;
    }
    if control.scheme() == "https"
        && control.port().is_none()
        && matches!(
            control.domain(),
            Some("controlplane.tailscale.com" | "login.tailscale.com")
        )
    {
        target.scheme() == "https"
            && target
                .domain()
                .is_some_and(|host| host == "tailscale.com" || host.ends_with(".tailscale.com"))
    } else {
        control.scheme() == target.scheme()
            && control.host() == target.host()
            && control.port() == target.port()
    }
}

/// 解析控制端或浏览器链接原文，拒绝非 HTTP(S)、凭据和有歧义的输入。
pub fn parse_http_url(raw: &str) -> Option<Url> {
    // URL 解析会删除制表符、空凭证并补齐缺少的斜杠，不能只看解析结果。
    if !valid_text(raw) {
        return None;
    }
    let (scheme, rest) = raw.split_once("://")?;
    let authority = rest.split(['/', '?', '#']).next()?;
    if !(scheme.eq_ignore_ascii_case("https") || scheme.eq_ignore_ascii_case("http"))
        || authority.is_empty()
        || authority.contains(['@', '%'])
        || authority.ends_with(':')
    {
        return None;
    }
    let target = Url::parse(raw).ok()?;
    (target.as_str().len() <= MAX_BROWSER_URL_BYTES && valid_endpoint(&target)).then_some(target)
}

#[cfg(feature = "async_tokio")]
pub(crate) fn parse_browser_url(control: &Url, raw: &str) -> Option<Url> {
    let target = parse_http_url(raw)?;
    allowed_origin(control, &target).then_some(target)
}

#[cfg(all(test, feature = "async_tokio"))]
mod tests {
    use super::*;

    #[test]
    fn official_control_requires_https_and_a_real_domain_boundary() {
        for server in ["controlplane.tailscale.com", "login.tailscale.com"] {
            let control = Url::parse(&format!("https://{server}")).unwrap();
            for good in [
                "https://tailscale.com/a",
                "HTTPS://Login.Tailscale.COM:443/a?q=a%20b@c",
                "https://eu.login.tailscale.com/consent",
            ] {
                assert!(parse_browser_url(&control, good).is_some());
            }
            for bad in [
                "http://login.tailscale.com/a",
                "https://nottailscale.com/a",
                "https://tailscale.com.evil.example/a",
                "https://login.tailscale.com@evil.example/a",
                "https://guest:pass@login.tailscale.com/a",
                "https://127.0.0.1/a",
            ] {
                assert!(!valid_browser_url(&control, &Url::parse(bad).unwrap()));
            }
            for malformed in [
                "https://.tailscale.com/a",
                "https://login..tailscale.com/a",
                "https://-bad.tailscale.com/a",
            ] {
                assert!(parse_browser_url(&control, malformed).is_none());
            }
        }
    }

    #[test]
    fn custom_control_requires_exact_origin() {
        for server in [
            "https://head.example:8443/api/",
            "http://head.example:8443/api/",
            "http://[::1]:8443/",
            "https://controlplane.tailscale.com.evil.example:8443/",
        ] {
            let control = Url::parse(server).unwrap();
            assert!(valid_browser_url(
                &control,
                &control.join("/login").unwrap()
            ));
            for bad in [
                "https://head.example/",
                "http://head.example/",
                "https://login.tailscale.com/",
                "https://login.head.example:8443/",
            ] {
                assert!(parse_browser_url(&control, bad).is_none());
            }
            let mut changed = control.clone();
            changed
                .set_scheme(if control.scheme() == "http" {
                    "https"
                } else {
                    "http"
                })
                .unwrap();
            assert!(!valid_browser_url(&control, &changed));
        }
        let control = Url::parse("https://head.example/").unwrap();
        assert!(parse_browser_url(&control, "https://HEAD.example:443/login").is_some());
        for server in ["ftp://head.example/", "https://user@head.example/"] {
            assert!(!valid_browser_url(&Url::parse(server).unwrap(), &control));
        }
    }

    #[test]
    fn rejects_ambiguous_wire_values_before_url_normalization() {
        let control = Url::parse("https://head.example/").unwrap();
        for raw in [
            "",
            "login",
            "//head.example/a",
            "https:head.example/a",
            "https:///head.example/a",
            "https://head.example:/a",
            "https://head.example:0/a",
            "https://head.example:65536/a",
            "https://@head.example/a",
            "https://:@head.example/a",
            " https://head.example/",
            "https://head.ex\tample/a",
            "https://head.example/a\n",
            "https://head.example/a b",
            "https://head.example/a\u{00a0}b",
            "https://head.example/\0",
            "https://head.example/\u{7f}",
            "https://head.example\\a",
            "https://head.example/%zz",
            "https://head.example/%a",
            "javascript:alert(1)",
            "file://head.example/a",
            "data:text/plain,head.example",
        ] {
            assert!(parse_browser_url(&control, raw).is_none(), "{raw:?}");
        }
        let mut raw = control.to_string();
        raw.push_str(&"a".repeat(MAX_BROWSER_URL_BYTES - raw.len()));
        assert!(parse_browser_url(&control, &raw).is_some());
        raw.push('a');
        assert!(parse_browser_url(&control, &raw).is_none());
        assert!(!valid_browser_url(&control, &Url::parse(&raw).unwrap()));
    }
}
