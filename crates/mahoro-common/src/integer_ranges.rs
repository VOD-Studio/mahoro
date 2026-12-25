//! Mihomo's unsigned integer range syntax for configuration fields.

use std::ops::RangeInclusive;

const MAX_RANGES: usize = 28;

/// Parse a slash- or comma-separated list such as `80/443/8000-8080`.
///
/// An empty result represents an unconstrained field. Each endpoint is parsed as
/// `T` and rejected if it overflows `T` rather than silently truncating.
pub fn parse_unsigned_ranges<T: Copy + Default + Ord + TryFrom<u64>>(
    value: &str,
) -> Result<Vec<RangeInclusive<T>>, String> {
    let value = value.trim();
    if matches!(value, "" | "*") {
        return Ok(Vec::new());
    }
    let segments = value.split(['/', ',']);
    if segments.clone().count() > MAX_RANGES {
        return Err(format!(
            "intRanges error, too many ranges to use, maximum support {MAX_RANGES} ranges"
        ));
    }
    segments
        .filter(|segment| !segment.is_empty())
        .map(parse_unsigned_range)
        .collect()
}

/// Parse a slice of individual unsigned integer range strings such as `["80", "8000-8080"]`.
pub fn parse_unsigned_ranges_from_list<T: Copy + Default + Ord + TryFrom<u64>>(
    list: &[String],
) -> Result<Vec<RangeInclusive<T>>, String> {
    list.iter()
        .filter(|segment| !segment.is_empty())
        .map(|segment| parse_unsigned_range(segment))
        .collect()
}

fn parse_unsigned_range<T: Copy + Default + Ord + TryFrom<u64>>(
    segment: &str,
) -> Result<RangeInclusive<T>, String> {
    let segment = segment.trim();
    if segment.is_empty() {
        return Ok(T::default()..=T::default());
    }
    let parse_endpoint = |endpoint: &str| {
        let endpoint = endpoint.trim_matches(['[', ']', ' ']);
        let invalid = || format!("invalid range: {segment}");
        if !endpoint.bytes().all(|byte| byte.is_ascii_digit()) {
            return Err(invalid());
        }
        endpoint
            .parse::<u64>()
            .ok()
            .and_then(|value| T::try_from(value).ok())
            .ok_or_else(invalid)
    };
    let (start, end) = segment.split_once('-').unwrap_or((segment, segment));
    let start = parse_endpoint(start)?;
    let end = parse_endpoint(end)?;
    Ok(if start <= end {
        start..=end
    } else {
        end..=start
    })
}

#[cfg(test)]
mod tests {
    use super::{parse_unsigned_ranges, parse_unsigned_ranges_from_list};

    #[test]
    fn unsigned_ranges_keep_order_skip_empty_fields_and_sort_endpoints() {
        assert_eq!(
            parse_unsigned_ranges::<u16>(" /[8080-80]//  ,443,65535-0 ").unwrap(),
            [80..=8080, 0..=0, 443..=443, 0..=65535]
        );
        for empty in ["", "  *  ", "///"] {
            assert!(parse_unsigned_ranges::<u64>(empty).unwrap().is_empty());
        }
    }

    #[test]
    fn unsigned_ranges_count_empty_segments_and_reject_invalid_endpoints() {
        assert!(
            parse_unsigned_ranges::<u64>(&"/".repeat(27))
                .unwrap()
                .is_empty()
        );
        assert_eq!(
            parse_unsigned_ranges::<u64>(&"/".repeat(28)).unwrap_err(),
            "intRanges error, too many ranges to use, maximum support 28 ranges"
        );
        for value in ["+2", "-2", "2-3-4", "2-\t3", "18446744073709551616"] {
            assert_eq!(
                parse_unsigned_ranges::<u64>(value).unwrap_err(),
                format!("invalid range: {value}")
            );
        }
    }

    #[test]
    fn unsigned_ranges_reject_values_outside_target_width() {
        for value in ["65536", "70000", "80-65536", "65536-80", "443/65537"] {
            assert!(parse_unsigned_ranges::<u16>(value).is_err(), "{value}");
        }
        for value in ["256", "300", "0-256", "18446744073709551615"] {
            assert!(parse_unsigned_ranges::<u8>(value).is_err(), "{value}");
        }
        let full = parse_unsigned_ranges::<u16>("0-65535").unwrap();
        assert_eq!(full.len(), 1);
        assert_eq!(full[0], 0..=65535);
        let max_u8 = parse_unsigned_ranges::<u8>("255").unwrap();
        assert_eq!(max_u8.len(), 1);
        assert_eq!(max_u8[0], 255..=255);
        assert!(
            parse_unsigned_ranges_from_list::<u16>(&["80".to_owned(), "65536".to_owned()]).is_err()
        );
        assert_eq!(
            parse_unsigned_ranges_from_list::<u16>(&["443".to_owned(), "8080-8000".to_owned()])
                .unwrap(),
            [443..=443, 8000..=8080]
        );
    }
}
