/// Parses a Mihomo bandwidth string as bytes per second.
pub fn parse_bandwidth(value: &str) -> u64 {
    if let Ok(mbps) = value.parse::<isize>() {
        return u64::try_from(mbps)
            .unwrap_or_default()
            .wrapping_mul(1_000_000)
            / 8;
    }
    let end = value
        .bytes()
        .position(|byte| !byte.is_ascii_digit())
        .unwrap_or(value.len());
    if end == 0 {
        return 0;
    }
    let (amount, unit) = value.split_at(end);
    let Some(unit) = unit
        .trim_start_matches(|ch: char| ch.is_ascii_whitespace())
        .strip_suffix("ps")
    else {
        return 0;
    };
    let (prefix, bytes) = match unit.as_bytes() {
        [b'b'] => (None, false),
        [b'B'] => (None, true),
        [prefix, b'b'] => (Some(prefix), false),
        [prefix, b'B'] => (Some(prefix), true),
        _ => return 0,
    };
    let scale = match prefix {
        None => 1,
        Some(b'K') => 1_000,
        Some(b'M') => 1_000_000,
        Some(b'G') => 1_000_000_000,
        Some(b'T') => 1_000_000_000_000,
        _ => return 0,
    };
    amount
        .parse::<u64>()
        .unwrap_or(u64::MAX)
        .wrapping_mul(scale)
        / if bytes { 1 } else { 8 }
}
