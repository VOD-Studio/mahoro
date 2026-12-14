//! yaml.v3 decodes listener ports as Go int. The actual listener checks
//! its socket range at bind time, after configuration testing.

use serde::de::{self, Deserializer, Visitor};
use std::fmt;

pub(crate) fn listener_port<'de, D: Deserializer<'de>>(input: D) -> Result<isize, D::Error> {
    input.deserialize_any(Port)
}

// Unsupported wide integers fall through the Go scalar resolver's float path.
// It checks the upper bound before converting to int64, then checks the target
// int width. On x86, converting +2^63 yields the minimum signed integer.
pub(super) fn from_float(n: f64) -> Option<isize> {
    if n.is_nan() || n > i64::MAX as f64 {
        return None;
    }
    // Go's software conversion in runtime/vlrt.go zeroes the high and low
    // words on this overflow path on ARM and 386. MIPS instead overflows int.
    if cfg!(any(target_arch = "arm", target_arch = "x86")) && n <= -(u64::MAX as f64) {
        return Some(0);
    }
    let signed = if cfg!(any(target_arch = "x86", target_arch = "x86_64")) && n == i64::MAX as f64 {
        i64::MIN
    } else {
        n as i64
    };
    isize::try_from(signed).ok()
}

struct Port;

impl Visitor<'_> for Port {
    type Value = isize;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("a listener port integer")
    }

    fn visit_unit<E>(self) -> Result<isize, E> {
        Ok(0)
    }

    fn visit_i64<E: de::Error>(self, value: i64) -> Result<isize, E> {
        isize::try_from(value).map_err(E::custom)
    }

    fn visit_u64<E: de::Error>(self, value: u64) -> Result<isize, E> {
        isize::try_from(value).map_err(E::custom)
    }

    fn visit_i128<E: de::Error>(self, value: i128) -> Result<isize, E> {
        match i64::try_from(value) {
            Ok(n) => self.visit_i64(n),
            Err(_) if value < 0 => self.visit_f64(value as f64),
            Err(_) => self.visit_u128(value as u128),
        }
    }

    fn visit_u128<E: de::Error>(self, value: u128) -> Result<isize, E> {
        isize::try_from(value).map_err(E::custom)
    }

    fn visit_f64<E: de::Error>(self, value: f64) -> Result<isize, E> {
        from_float(value).ok_or_else(|| E::custom("expected listener port integer"))
    }
}
