//! On Android, use the fixed offset Bionic reports at application startup.

use std::fmt;

use time::{OffsetDateTime, Timestamp, UtcOffset};

/// Go's zero time is always in UTC, including on Android.
pub const GO_ZERO: OffsetDateTime = time::macros::datetime!(0001-01-01 0:00 UTC);

/// Capture the Android process's local offset before starting work.
pub fn initialize() {
    #[cfg(target_os = "android")]
    {
        let _ = android_offset();
    }
}

pub fn to_local(time: OffsetDateTime) -> OffsetDateTime {
    #[cfg(target_os = "android")]
    let offset = UtcOffset::from_whole_seconds(android_offset());
    #[cfg(not(target_os = "android"))]
    let offset = UtcOffset::local_offset_at(time);
    time.to_offset(offset.unwrap_or(UtcOffset::UTC))
}

pub fn now() -> OffsetDateTime {
    to_local(OffsetDateTime::now_utc())
}

pub fn log_now() -> String {
    Rfc3339::local(OffsetDateTime::now_utc(), Fraction::Nanos).render()
}

pub fn rfc3339_now_seconds() -> String {
    Rfc3339::local(OffsetDateTime::now_utc(), Fraction::None).render()
}

pub fn clock_now() -> String {
    let (hour, minute, second) = local_clock(OffsetDateTime::now_utc()).0.to_hms();
    format!("{hour:02}:{minute:02}:{second:02}")
}

pub fn system_time_log(time: Timestamp) -> String {
    let (local, offset) = local_clock(time.into());
    let (hour, minute, second) = local.to_hms();
    let (sign, hours, minutes) = offset_minutes(offset, cfg!(target_os = "android"));
    format!(
        "{} {hour:02}:{minute:02}:{second:02} {sign}{hours:02}{minutes:02}",
        local.date()
    )
}

pub fn wire_timestamp(time: &OffsetDateTime) -> Result<String, &'static str> {
    Ok(wire_stamp(*time)?.render())
}

fn wire_stamp(time: OffsetDateTime) -> Result<Rfc3339, &'static str> {
    #[cfg(target_os = "android")]
    {
        if time == GO_ZERO {
            return Ok(Rfc3339(GO_ZERO, 0, Fraction::None));
        }
        if android_offset().unsigned_abs() >= 24 * 60 * 60 {
            return Err("timezone hour outside of range [0,23]");
        }
        Ok(Rfc3339::local(time, Fraction::Trimmed))
    }
    #[cfg(not(target_os = "android"))]
    {
        Ok(Rfc3339(
            time,
            time.offset().whole_seconds(),
            Fraction::AutoSi,
        ))
    }
}

pub fn serialize<S: serde::Serializer>(
    time: &OffsetDateTime,
    serializer: S,
) -> Result<S::Ok, S::Error> {
    serializer.collect_str(&wire_stamp(*time).map_err(serde::ser::Error::custom)?)
}

/// Serializes a timestamp originally captured in the process's local timezone.
pub fn serialize_local<S: serde::Serializer>(
    time: &OffsetDateTime,
    serializer: S,
) -> Result<S::Ok, S::Error> {
    #[cfg(target_os = "android")]
    return serialize(time, serializer);
    #[cfg(not(target_os = "android"))]
    serializer.collect_str(&Rfc3339::local(*time, Fraction::Trimmed))
}

fn local_clock(time: OffsetDateTime) -> (OffsetDateTime, i32) {
    #[cfg(target_os = "android")]
    {
        // Bionic can report offsets outside UtcOffset's range. Logs still use
        // the actual wall clock; only JSON timestamps reject invalid zones.
        let offset = android_offset();
        let local = time.to_offset(UtcOffset::UTC) + time::SignedDuration::seconds(offset.into());
        (local, offset)
    }
    #[cfg(not(target_os = "android"))]
    {
        let local = to_local(time);
        (local, local.offset().whole_seconds())
    }
}

#[cfg(target_os = "android")]
#[expect(
    unsafe_code,
    reason = "Bionic supplies the Android process timezone through localtime_r"
)]
fn android_offset() -> i32 {
    use std::mem::MaybeUninit;
    use std::sync::OnceLock;

    static OFFSET: OnceLock<i32> = OnceLock::new();
    *OFFSET.get_or_init(|| {
        let now = Timestamp::now().as_seconds() as libc::time_t;
        let mut local = MaybeUninit::<libc::tm>::uninit();
        // Both pointers refer to valid storage and Bionic initializes local on success.
        let result = unsafe { libc::localtime_r(&now, local.as_mut_ptr()) };
        if result.is_null() {
            return 0;
        }
        // A non-null return from localtime_r means the output is initialized.
        let offset = unsafe { local.assume_init() }.tm_gmtoff;
        #[cfg(target_pointer_width = "64")]
        let offset = i32::try_from(offset).unwrap_or_default();
        offset
    })
}

enum Fraction {
    None,
    Nanos,
    #[cfg(not(target_os = "android"))]
    AutoSi,
    Trimmed,
}

struct Rfc3339(OffsetDateTime, i32, Fraction);

impl Rfc3339 {
    fn local(time: OffsetDateTime, fraction: Fraction) -> Self {
        let (local, offset) = local_clock(time);
        Self(local, offset, fraction)
    }

    fn render(&self) -> String {
        use fmt::Write;

        let mut text = String::with_capacity(35); // YYYY-MM-DDTHH:MM:SS.nnnnnnnnn+HH:MM
        write!(text, "{self}").expect("writing to a String cannot fail");
        text
    }
}

impl fmt::Display for Rfc3339 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let Self(local, offset, fraction) = self;
        let (hour, minute, second, mut nanos) = local.to_hms_nano();
        write!(f, "{}T{hour:02}:{minute:02}:{second:02}", local.date())?;
        match fraction {
            Fraction::Nanos => write!(f, ".{nanos:09}")?,
            #[cfg(not(target_os = "android"))]
            Fraction::AutoSi if nanos != 0 => {
                // Provider and health timestamps use 3, 6 or 9 fractional digits.
                if nanos.is_multiple_of(1_000_000) {
                    write!(f, ".{:03}", nanos / 1_000_000)?;
                } else if nanos.is_multiple_of(1_000) {
                    write!(f, ".{:06}", nanos / 1_000)?;
                } else {
                    write!(f, ".{nanos:09}")?;
                }
            }
            Fraction::Trimmed if nanos != 0 => {
                let mut width = 9;
                while nanos.is_multiple_of(10) {
                    nanos /= 10;
                    width -= 1;
                }
                write!(f, ".{nanos:0width$}")?;
            }
            _ => {}
        }
        let android = cfg!(target_os = "android");
        if *offset == 0 && (android || !matches!(fraction, Fraction::None)) {
            return f.write_str("Z");
        }
        let truncate = android || matches!(fraction, Fraction::Trimmed);
        let (sign, hours, minutes) = offset_minutes(*offset, truncate);
        write!(f, "{sign}{hours:02}:{minutes:02}")
    }
}

fn offset_minutes(offset: i32, truncate: bool) -> (char, u32, u32) {
    // Go truncates historical offset seconds; other local stamps round them.
    let (negative, minutes) = if truncate {
        let minutes = offset / 60;
        (minutes < 0, minutes.unsigned_abs())
    } else {
        (offset < 0, ((offset.unsigned_abs() + 30) / 60).min(1439))
    };
    let sign = if negative { '-' } else { '+' };
    (sign, minutes / 60, minutes % 60)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn go_zero_is_a_utc_string_even_with_a_local_zone() {
        assert_eq!(wire_timestamp(&GO_ZERO).unwrap(), "0001-01-01T00:00:00Z");
    }

    #[cfg(not(target_os = "android"))]
    #[test]
    fn wire_stamps_preserve_offset_and_fractional_precision() {
        let epoch = OffsetDateTime::UNIX_EPOCH.to_offset(UtcOffset::from_hms(-3, -30, 0).unwrap());
        for (nanos, suffix) in [
            (0, ""),
            (120_000_000, ".120"),
            (120_100_000, ".120100"),
            (120_100_010, ".120100010"),
        ] {
            let time = epoch.replace_nanosecond(nanos).unwrap();
            let expected = format!("1969-12-31T20:30:00{suffix}-03:30");
            assert_eq!(wire_timestamp(&time).unwrap(), expected);
            assert_eq!(
                serialize(&time, serde_json::value::Serializer).unwrap(),
                expected
            );
        }
    }

    #[test]
    fn local_connection_stamps_trim_only_trailing_zeros() {
        let time = OffsetDateTime::from_unix_timestamp_nanos(1_230_000).unwrap();
        let value = serialize_local(&time, serde_json::value::Serializer).unwrap();
        let suffix = &value.as_str().unwrap()[19..];
        assert_eq!(suffix.split(['+', '-', 'Z']).next(), Some(".00123"));
    }
}
