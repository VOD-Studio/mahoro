//! Byte-level wildcard matching (`*` matches 0+ bytes, `?` matches 1 byte).
//!
//! Ported and gate-verified from `reference/mihomo/component/wildcard/wildcard.go`.

/// Matches `s` against `pattern` using byte-level `*` and `?` wildcards.
///
/// Mirrors `component/wildcard.Match` in mihomo:
/// - `*` matches zero or more bytes.
/// - `?` matches any single byte (not Unicode scalar value).
/// - Matching is case-sensitive.
#[must_use]
pub fn r#match(pattern: &str, s: &str) -> bool {
    match_bytes(pattern.as_bytes(), s.as_bytes())
}

/// Byte-slice variant of [`r#match`].
#[must_use]
pub fn match_bytes(pattern: &[u8], s: &[u8]) -> bool {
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
    fn upstream_table_cases() {
        let cases = [
            ("", "", true),
            ("*", "", true),
            ("**", "", true),
            ("?", "", false),
            ("?*", "", false),
            ("*?", "", false),
            ("", "a", false),
            ("a", "a", true),
            ("*", "a", true),
            ("?", "a", true),
            ("match * with *", "match a string with two *", true),
            (
                "match a ??ring with two ?",
                "match a string with two ?",
                true,
            ),
            ("abc.*.hjg", "abc.edf.hjg", true),
            ("abc.*.hjq", "abc.edf.hjg", false),
            ("??.edf.hjg", "abc.edf.hjg", false),
            ("?", "😃", false),
            ("????", "😃", true),
            (
                "*.cdn-*-*.video**.com",
                "r4.cdn-aa-wow-this-is-long-a1.video-yajusenpai1145141919810.com",
                true,
            ),
        ];
        for (pat, s, expected) in cases {
            assert_eq!(r#match(pat, s), expected, "pattern={pat:?}, s={s:?}");
        }
    }
}
