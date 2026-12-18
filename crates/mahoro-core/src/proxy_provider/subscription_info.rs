//! Subscription-Userinfo values are parsed as decimal integers first, then Go floats.

use serde::Serialize;

#[derive(Clone, Copy, Default, PartialEq, Eq, Serialize)]
#[serde(rename_all = "PascalCase")]
pub struct SubscriptionInfo {
    pub upload: i64,
    pub download: i64,
    pub total: i64,
    pub expire: i64,
}

impl SubscriptionInfo {
    pub(super) fn parse(header: &str) -> Self {
        let mut info = Self::default();
        let header = header.to_ascii_lowercase();
        #[cfg(not(feature = "embed"))]
        let header = header.replace(' ', "");
        for (field, value) in header.split(';').filter_map(|field| field.split_once('=')) {
            #[cfg(feature = "embed")]
            let (field, value) = (field.trim(), value.trim());
            let Some(number) = parse_value(value) else {
                continue;
            };
            #[cfg(feature = "embed")]
            if number < 0 || value.starts_with('-') {
                continue;
            }
            match field {
                "upload" => info.upload = number,
                "download" => info.download = number,
                "total" => info.total = number,
                "expire" => info.expire = number,
                _ => {}
            }
        }
        info
    }
}

fn parse_value(value: &str) -> Option<i64> {
    if let Ok(number) = value.parse::<i64>() {
        return Some(number);
    }
    // The pinned amd64 Go conversion yields MinInt64 for non-finite or out-of-range
    // floats. An overflowing exponent, however, is a parse error and keeps the old value.
    if matches!(
        value,
        "nan" | "inf" | "+inf" | "-inf" | "infinity" | "+infinity" | "-infinity"
    ) {
        return Some(i64::MIN);
    }
    let unsigned = value.strip_prefix(['+', '-']).unwrap_or(value);
    let hex = unsigned.starts_with("0x");
    let normalized;
    let value = if value.contains('_') {
        let bytes = unsigned.as_bytes();
        let exponent = unsigned
            .find(if hex { 'p' } else { 'e' })
            .unwrap_or(bytes.len());
        for (index, _) in unsigned.match_indices('_') {
            let digit = |b: &u8| {
                if hex && index < exponent {
                    b.is_ascii_hexdigit()
                } else {
                    b.is_ascii_digit()
                }
            };
            let after_prefix = hex && index == 2;
            if !(after_prefix || index > 0 && digit(&bytes[index - 1]))
                || !bytes.get(index + 1).is_some_and(digit)
            {
                return None;
            }
        }
        normalized = value.replace('_', "");
        &normalized
    } else {
        value
    };
    let number = if hex {
        hex_float(value)?
    } else {
        value.parse::<f64>().ok()?
    };
    number
        .is_finite()
        .then_some(if number >= -(i64::MIN as f64) {
            i64::MIN
        } else {
            number as i64
        })
}

fn hex_float(value: &str) -> Option<f64> {
    let unsigned = value.strip_prefix(['+', '-']).unwrap_or(value);
    let (mantissa, exponent) = unsigned.strip_prefix("0x")?.split_once('p')?;
    let mut shift = exponent.parse::<i32>().ok()?;
    let (integer, fraction) = mantissa.split_once('.').unwrap_or((mantissa, ""));
    if integer.is_empty() && fraction.is_empty() {
        return None;
    }
    let mut digits = 0u64;
    for ch in integer.chars().chain(fraction.chars()) {
        let digit = ch.to_digit(16)?;
        if digits <= u64::MAX >> 4 {
            digits = digits << 4 | u64::from(digit);
        } else {
            // Keep enough precision for float64, including whether any discarded bit was set.
            digits |= u64::from(digit != 0);
            shift = shift.saturating_add(4);
        }
    }
    if digits == 0 {
        return Some(0.0);
    }
    shift = shift.saturating_sub(i32::try_from(fraction.len()).ok()?.saturating_mul(4));
    let magnitude = digits as f64 * 2f64.powi(shift.clamp(-2048, 2048));
    Some(if value.starts_with('-') {
        -magnitude
    } else {
        magnitude
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decimal_integers_keep_precision_before_floating_point_fallback() {
        assert_eq!(parse_value("9223372036854775807"), Some(i64::MAX));
        assert_eq!(parse_value("9223372036854775808"), Some(i64::MIN));
        assert_eq!(parse_value("1_000.75"), Some(1000));
        assert_eq!(parse_value("-1.3_5e2"), Some(-135));
        assert_eq!(parse_value("0x1.2p10"), Some(1152));
        assert_eq!(parse_value("0x_f.fp+4"), Some(255));
        assert_eq!(parse_value("0x1.0000_0000_0000_0000_123p+1"), Some(2));
        assert_eq!(parse_value("nan"), Some(i64::MIN));
    }

    #[test]
    fn invalid_repeated_fields_do_not_overwrite_valid_values() {
        let info = SubscriptionInfo::parse(
            "Upload=20;upload=1__3;download=31;download=1e309;total=56;total=+NaN;expire=-42.9",
        );
        assert_eq!(
            (info.upload, info.download, info.total, info.expire),
            (20, 31, 56, if cfg!(feature = "embed") { 0 } else { -42 })
        );
        for invalid in ["0x1", "0x.p3", "0x1_.2p3", "1_e2", "1e_2", "_1", "1_"] {
            assert_eq!(parse_value(invalid), None, "{invalid}");
        }
    }
}
