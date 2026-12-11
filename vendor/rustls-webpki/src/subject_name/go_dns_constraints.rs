//! The DNS subtree grammar and matching used by Go 1.27's X.509 verifier.

use super::Subtrees;
use crate::Error;

pub(super) fn valid_name(name: &[u8], constraint: bool) -> bool {
    if name.is_empty() {
        return true;
    }
    let domain = if constraint {
        name.strip_prefix(b".").unwrap_or(name)
    } else {
        name
    };
    domain
        .split(|&byte| byte == b'.')
        .all(|label| !label.is_empty() && label.iter().all(|byte| (33..=126).contains(byte)))
}

pub(super) fn matches(name: &[u8], base: &[u8], subtrees: Subtrees) -> Result<bool, Error> {
    if !valid_name(base, true) {
        return Err(Error::MalformedNameConstraint);
    }
    if base.is_empty() || has_label_suffix(name, base) {
        return Ok(true);
    }
    if subtrees == Subtrees::Excluded && name.starts_with(b"*") {
        // A wildcard may cover the first label of an excluded name. A
        // permitted constraint never expands the wildcard in this direction.
        if let (Some(wildcard_parent), Some(base_parent)) =
            (after_first_label(name), after_first_label(base))
        {
            return Ok(wildcard_parent.eq_ignore_ascii_case(base_parent));
        }
    }
    Ok(false)
}

fn has_label_suffix(name: &[u8], base: &[u8]) -> bool {
    let Some(offset) = name.len().checked_sub(base.len()) else {
        return false;
    };
    (offset == 0 || base.starts_with(b".") || name[offset - 1] == b'.')
        && name[offset..].eq_ignore_ascii_case(base)
}

fn after_first_label(name: &[u8]) -> Option<&[u8]> {
    name.splitn(2, |&byte| byte == b'.').nth(1)
}
