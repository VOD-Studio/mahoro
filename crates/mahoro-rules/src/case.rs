//! Case handling shared by domain tries and routing rules.

use std::borrow::Cow;

mod lowercase;

/// Applies the pinned reference's simple lowercase mapping.
pub(crate) fn go_to_lower(s: &str) -> String {
    if s.is_ascii() {
        return s.to_ascii_lowercase();
    }
    s.chars().map(lowercase::to_lowercase).collect()
}

/// Applies [`go_to_lower`] without allocating when `s` is already lowercase ASCII.
pub(crate) fn go_to_lower_cow(s: &str) -> Cow<'_, str> {
    if s.is_ascii() && !s.bytes().any(|b| b.is_ascii_uppercase()) {
        Cow::Borrowed(s)
    } else {
        Cow::Owned(go_to_lower(s))
    }
}

/// Compare the Unicode simple-fold classes used by Go's strings.EqualFold.
/// Simple folding compares one scalar at a time, so ß never expands to ss.
pub(crate) fn equal_fold(left: &str, right: &str) -> bool {
    if left.is_ascii() && right.is_ascii() {
        return left.eq_ignore_ascii_case(right);
    }
    left.chars().map(fold).eq(right.chars().map(fold))
}

fn fold(ch: char) -> char {
    // Unicode 17.0.0. Use ToLower of the smallest member of each Go
    // unicode.SimpleFold cycle as its representative. Singletons map to
    // themselves. Only these scalars differ from plain simple lowercase.
    match ch {
        '\u{0130}' => '\u{0130}',
        '\u{017f}' => '\u{0073}',
        '\u{0399}' => '\u{0345}',
        '\u{039c}' => '\u{00b5}',
        '\u{03b9}' => '\u{0345}',
        '\u{03bc}' => '\u{00b5}',
        '\u{03c2}' => '\u{03c3}',
        '\u{03d0}' => '\u{03b2}',
        '\u{03d1}' => '\u{03b8}',
        '\u{03d5}' => '\u{03c6}',
        '\u{03d6}' => '\u{03c0}',
        '\u{03f0}' => '\u{03ba}',
        '\u{03f1}' => '\u{03c1}',
        '\u{03f5}' => '\u{03b5}',
        '\u{1c80}' => '\u{0432}',
        '\u{1c81}' => '\u{0434}',
        '\u{1c82}' => '\u{043e}',
        '\u{1c83}' => '\u{0441}',
        '\u{1c84}' => '\u{0442}',
        '\u{1c85}' => '\u{0442}',
        '\u{1c86}' => '\u{044a}',
        '\u{1c87}' => '\u{0463}',
        '\u{1e9b}' => '\u{1e61}',
        '\u{1fbe}' => '\u{0345}',
        '\u{1fd3}' => '\u{0390}',
        '\u{1fe3}' => '\u{03b0}',
        '\u{a64a}' => '\u{1c88}',
        '\u{a64b}' => '\u{1c88}',
        '\u{fb06}' => '\u{fb05}',
        _ => lowercase::to_lowercase(ch),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exact_and_wildcard_process_case_folding_differ() {
        assert!(equal_fold("Straße", "STRAẞE"));
        assert!(!equal_fold("Straße", "STRASSE"));
        assert!(equal_fold("Σςσ", "ςΣΣ"));
        assert!(equal_fold("Kſµ", "kSΜ"));
        assert!(!equal_fold("İ", "i"));
        assert_eq!(go_to_lower("İΣς"), "iσς");
        assert_eq!(go_to_lower("ſ"), "ſ");
    }
}
