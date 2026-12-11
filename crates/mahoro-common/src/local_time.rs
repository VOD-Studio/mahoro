//! On Android, use the fixed offset Bionic reports at application startup.

use chrono::{DateTime, SecondsFormat, TimeDelta, TimeZone, Utc};

#[cfg(not(target_os = "android"))]
use chrono::Local;

/// Capture the Android process's local offset before starting work.
pub fn initialize() {
    #[cfg(target_os = "android")]
    {
        let _ = android_offset();
    }
}

pub fn log_now() -> String {
    #[cfg(target_os = "android")]
    {
        rfc3339_with_offset(Utc::now(), android_offset(), Fraction::Nanos)
    }
    #[cfg(not(target_os = "android"))]
    {
        Local::now().to_rfc3339_opts(SecondsFormat::Nanos, true)
    }
}

pub fn rfc3339_now_seconds() -> String {
    #[cfg(target_os = "android")]
    {
        rfc3339_with_offset(Utc::now(), android_offset(), Fraction::None)
    }
    #[cfg(not(target_os = "android"))]
    {
        Local::now().to_rfc3339_opts(SecondsFormat::Secs, false)
    }
}

pub fn clock_now() -> String {
    #[cfg(target_os = "android")]
    let now = Utc::now() + TimeDelta::seconds(i64::from(android_offset()));
    #[cfg(not(target_os = "android"))]
    let now = Local::now();
    now.format("%H:%M:%S").to_string()
}

pub fn system_time_log(time: DateTime<Utc>) -> String {
    #[cfg(target_os = "android")]
    {
        let offset = android_offset();
        let local = time + TimeDelta::seconds(i64::from(offset));
        let (sign, hours, minutes) = offset_minutes(offset);
        format!(
            "{} {sign}{hours:02}{minutes:02}",
            local.format("%Y-%m-%d %H:%M:%S")
        )
    }
    #[cfg(not(target_os = "android"))]
    {
        time.with_timezone(&Local)
            .format("%Y-%m-%d %H:%M:%S %z")
            .to_string()
    }
}

pub fn wire_timestamp<Tz: TimeZone>(time: &DateTime<Tz>) -> Result<String, &'static str> {
    #[cfg(target_os = "android")]
    {
        // Go's zero time is UTC even when time.Local is a fixed zone.
        if time.timestamp() == -62_135_596_800 && time.timestamp_subsec_nanos() == 0 {
            return Ok(time.to_rfc3339_opts(SecondsFormat::Secs, true));
        }
        let offset = android_offset();
        if offset.unsigned_abs() >= 24 * 60 * 60 {
            return Err("timezone hour outside of range [0,23]");
        }
        Ok(rfc3339_with_offset(
            time.to_utc(),
            offset,
            Fraction::Trimmed,
        ))
    }
    #[cfg(not(target_os = "android"))]
    {
        Ok(time.to_rfc3339_opts(SecondsFormat::AutoSi, true))
    }
}

#[cfg(target_os = "android")]
pub fn serialize<Tz: TimeZone, S: serde::Serializer>(
    time: &DateTime<Tz>,
    serializer: S,
) -> Result<S::Ok, S::Error> {
    serializer.serialize_str(&wire_timestamp(time).map_err(serde::ser::Error::custom)?)
}

/// Serializes a timestamp originally captured in the process's local timezone.
pub fn serialize_local<S: serde::Serializer>(
    time: &DateTime<Utc>,
    serializer: S,
) -> Result<S::Ok, S::Error> {
    #[cfg(target_os = "android")]
    return serialize(time, serializer);
    #[cfg(not(target_os = "android"))]
    {
        let offset = time.with_timezone(&Local).offset().local_minus_utc();
        serializer.serialize_str(&rfc3339_with_offset(*time, offset, Fraction::Trimmed))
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
        let now = Utc::now().timestamp() as libc::time_t;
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
    #[cfg(target_os = "android")]
    None,
    #[cfg(target_os = "android")]
    Nanos,
    Trimmed,
}

fn rfc3339_with_offset(time: DateTime<Utc>, offset: i32, fraction: Fraction) -> String {
    use std::fmt::Write;

    let local = time + TimeDelta::seconds(i64::from(offset));
    let mut result = local.format("%Y-%m-%dT%H:%M:%S").to_string();
    let nanos = local.timestamp_subsec_nanos();
    match fraction {
        #[cfg(target_os = "android")]
        Fraction::Nanos => {
            let _ = write!(result, ".{nanos:09}");
        }
        Fraction::Trimmed if nanos != 0 => {
            result.push('.');
            result.push_str(format!("{nanos:09}").trim_end_matches('0'));
        }
        #[cfg(target_os = "android")]
        Fraction::None => {}
        Fraction::Trimmed => {}
    }
    if offset == 0 {
        result.push('Z');
    } else {
        // The local clock includes offset seconds. RFC 3339 prints whole minutes.
        let (sign, hours, minutes) = offset_minutes(offset);
        let _ = write!(result, "{sign}{hours:02}:{minutes:02}");
    }
    result
}

fn offset_minutes(offset: i32) -> (char, u32, u32) {
    let minutes = offset / 60;
    let sign = if minutes < 0 { '-' } else { '+' };
    let minutes = minutes.unsigned_abs();
    (sign, minutes / 60, minutes % 60)
}
