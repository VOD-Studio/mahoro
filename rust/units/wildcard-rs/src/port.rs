//! The Rust port of `component/wildcard/`.
//!
//! Byte-exact wildcard matching (`*` = 0+ bytes, `?` = 1 byte), matching
//! `component/wildcard/wildcard.go`.

#![forbid(unsafe_code)]

/// Port of `Match` (`component/wildcard/wildcard.go:16`).
pub fn r#match(pattern: String, s: String) -> Result<bool, String> {
    Ok(match_bytes(pattern.as_bytes(), s.as_bytes()))
}

fn match_bytes(pattern: &[u8], s: &[u8]) -> bool {
    if pattern.is_empty() {
        return s.is_empty();
    }
    if pattern == b"*" || s == pattern {
        return true;
    }

    let mut pattern_idx: usize = 0;
    let mut s_idx: usize = 0;
    let mut star: Option<usize> = None;
    let mut last_star: usize = 0;

    while s_idx < s.len() {
        if pattern_idx >= pattern.len() {
            if let Some(star_pos) = star {
                pattern_idx = star_pos + 1;
                last_star += 1;
                s_idx = last_star;
                continue;
            }
            return false;
        }
        match pattern[pattern_idx] {
            b'?' => {
                pattern_idx += 1;
                s_idx += 1;
            }
            b'*' => {
                star = Some(pattern_idx);
                last_star = s_idx;
                pattern_idx += 1;
            }
            b => {
                if b == s[s_idx] {
                    pattern_idx += 1;
                    s_idx += 1;
                } else if let Some(star_pos) = star {
                    pattern_idx = star_pos + 1;
                    last_star += 1;
                    s_idx = last_star;
                } else {
                    return false;
                }
            }
        }
    }

    while pattern_idx < pattern.len() && pattern[pattern_idx] == b'*' {
        pattern_idx += 1;
    }

    pattern_idx == pattern.len()
}

#[cfg(test)]
mod tests {
    use super::r#match;

    #[test]
    fn empty_and_basic_wildcards() {
        assert_eq!(r#match("".into(), "".into()), Ok(true));
        assert_eq!(r#match("*".into(), "".into()), Ok(true));
        assert_eq!(r#match("**".into(), "".into()), Ok(true));
        assert_eq!(r#match("?".into(), "".into()), Ok(false));
        assert_eq!(r#match("?*".into(), "".into()), Ok(false));
        assert_eq!(r#match("*?".into(), "".into()), Ok(false));
        assert_eq!(r#match("a".into(), "a".into()), Ok(true));
        assert_eq!(r#match("?".into(), "a".into()), Ok(true));
        assert_eq!(r#match("abc.*.hjg".into(), "abc.edf.hjg".into()), Ok(true));
        assert_eq!(r#match("abc.*.hjq".into(), "abc.edf.hjg".into()), Ok(false));
        assert_eq!(
            r#match("ab?.edf.hjg".into(), "abc.edf.hjg".into()),
            Ok(true)
        );
        assert_eq!(
            r#match("ab??.edf.hjg".into(), "abc.edf.hjg".into()),
            Ok(false)
        );
    }

    #[test]
    fn byte_level_utf8_and_backtracking() {
        // 4-byte emoji matches 4 '?' bytes, not 1 '?'
        assert_eq!(r#match("?".into(), "😃".into()), Ok(false));
        assert_eq!(r#match("????".into(), "😃".into()), Ok(true));
        assert_eq!(
            r#match(
                "*.cdn-*-*.video**.com".into(),
                "r4.cdn-aa-wow-this-is-long-a1.video-yajusenpai-very-long.com".into()
            ),
            Ok(true)
        );
    }
}
