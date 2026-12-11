//! Mihomo's unsigned integer range syntax for configuration fields.

use std::ops::RangeInclusive;

const MAX_RANGES: usize = 28;

/// Parse a slash- or comma-separated list such as `80/443/8000-8080`.
///
/// An empty result represents an unconstrained field. Each endpoint is parsed as a
/// `u64` and converted to the field's integer width before ordering the endpoints.
pub fn parse_unsigned_ranges<T: Ord>(
    value: &str,
    narrow: impl Fn(u64) -> T,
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
        .map(|segment| {
            let segment = segment.trim();
            if segment.is_empty() {
                return Ok(narrow(0)..=narrow(0));
            }
            let parse_endpoint = |endpoint: &str| {
                let endpoint = endpoint.trim_matches(['[', ']', ' ']);
                let invalid = || format!("invalid range: {segment}");
                if !endpoint.bytes().all(|byte| byte.is_ascii_digit()) {
                    return Err(invalid());
                }
                endpoint.parse::<u64>().map(&narrow).map_err(|_| invalid())
            };
            let (start, end) = segment.split_once('-').unwrap_or((segment, segment));
            let start = parse_endpoint(start)?;
            let end = parse_endpoint(end)?;
            Ok(if start <= end {
                start..=end
            } else {
                end..=start
            })
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::parse_unsigned_ranges;

    #[test]
    fn unsigned_ranges_keep_order_skip_empty_fields_and_narrow_before_sorting() {
        assert_eq!(
            parse_unsigned_ranges(" /[65538-3]//  ,80,65535-0 ", |n| n as u16).unwrap(),
            [2..=3, 0..=0, 80..=80, 0..=65535]
        );
        for empty in ["", "  *  ", "///"] {
            assert!(parse_unsigned_ranges(empty, |n| n).unwrap().is_empty());
        }
    }

    #[test]
    fn unsigned_ranges_count_empty_segments_and_reject_invalid_endpoints() {
        assert!(
            parse_unsigned_ranges(&"/".repeat(27), |n| n)
                .unwrap()
                .is_empty()
        );
        assert_eq!(
            parse_unsigned_ranges(&"/".repeat(28), |n| n).unwrap_err(),
            "intRanges error, too many ranges to use, maximum support 28 ranges"
        );
        for value in ["+2", "-2", "2-3-4", "2-\t3", "18446744073709551616"] {
            assert_eq!(
                parse_unsigned_ranges(value, |n| n).unwrap_err(),
                format!("invalid range: {value}")
            );
        }
        let largest = parse_unsigned_ranges("18446744073709551615", |n| n as u8).unwrap();
        assert_eq!(largest.len(), 1);
        assert_eq!(largest[0], 255..=255);
    }
}
