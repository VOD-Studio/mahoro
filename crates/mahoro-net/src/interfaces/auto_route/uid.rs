//! UID intervals selected to bypass automatic TUN routing.

use std::ops::RangeInclusive;

const LAST_UID: u32 = u32::MAX - 1;

pub(super) fn bypass_ranges(
    include: &[RangeInclusive<u32>],
    exclude: &[RangeInclusive<u32>],
) -> Vec<RangeInclusive<u32>> {
    let exclude = merged(exclude.to_vec());
    if include.is_empty() {
        return exclude;
    }
    let included = merged(include.to_vec());
    let allowed = subtract(included, &exclude);
    // Mihomo emits no UID rules when subtraction leaves an empty inclusion list.
    if allowed.is_empty() {
        return Vec::new();
    }

    let mut bypass = Vec::new();
    let mut next = 0u64;
    for range in allowed {
        let start = u64::from(*range.start());
        if next < start {
            bypass.push(next as u32..=(*range.start() - 1));
        }
        next = u64::from(*range.end()) + 1;
    }
    if next <= u64::from(LAST_UID) {
        bypass.push(next as u32..=LAST_UID);
    }
    merged(bypass)
}

fn merged(mut ranges: Vec<RangeInclusive<u32>>) -> Vec<RangeInclusive<u32>> {
    ranges.sort_unstable_by_key(|range| *range.start());
    let mut result: Vec<RangeInclusive<u32>> = Vec::new();
    for range in ranges {
        if let Some(previous) = result.last_mut()
            && *range.start() <= previous.end().saturating_add(1)
        {
            if range.end() > previous.end() {
                *previous = *previous.start()..=*range.end();
            }
        } else {
            result.push(range);
        }
    }
    result
}

fn subtract(
    included: Vec<RangeInclusive<u32>>,
    excluded: &[RangeInclusive<u32>],
) -> Vec<RangeInclusive<u32>> {
    if excluded.is_empty() {
        return included;
    }
    let mut cuts = excluded.iter().peekable();
    let mut allowed = Vec::new();
    for range in included {
        let mut next = u64::from(*range.start());
        let end = u64::from(*range.end()) + 1;
        while let Some(cut) = cuts.peek() {
            let cut_start = u64::from(*cut.start());
            if cut_start >= end {
                break;
            }
            if next < cut_start {
                allowed.push(next as u32..=(*cut.start() - 1));
            }
            let cut_end = u64::from(*cut.end()) + 1;
            if cut_end > end {
                next = end;
                break;
            }
            // The reference advances from the end of the exclusion even if it precedes
            // this inclusion. Keep that behavior for disjoint UID lists.
            next = cut_end;
            cuts.next();
        }
        if next < end {
            allowed.push(next as u32..=*range.end());
        }
    }
    merged(allowed)
}

#[cfg(test)]
mod tests {
    use std::slice::from_ref;

    use super::*;

    #[test]
    fn emits_only_nonincluded_or_explicitly_excluded_uids() {
        assert_eq!(
            bypass_ranges(from_ref(&(1..=4)), from_ref(&(2..=3))),
            [0..=0, 2..=3, 5..=LAST_UID]
        );
        assert_eq!(
            bypass_ranges(&[], &[2..=3, 4..=5, 1..=1]).as_slice(),
            from_ref(&(1..=5)),
        );
        assert!(bypass_ranges(from_ref(&(2..=3)), from_ref(&(2..=3))).is_empty());
        assert_eq!(
            bypass_ranges(from_ref(&(0..=LAST_UID)), from_ref(&(LAST_UID..=LAST_UID))).as_slice(),
            from_ref(&(LAST_UID..=LAST_UID)),
        );
    }

    #[test]
    fn a_long_exclusion_advances_past_every_covered_inclusion() {
        assert_eq!(
            bypass_ranges(&[0..=2, 5..=10], from_ref(&(1..=6))),
            [1..=6, 11..=LAST_UID]
        );
    }
}
