// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! General-query response and membership intervals.

use std::time::Duration;

use crate::packet::{ipv4_at, ipv6_at, u16_at};

fn decode8(code: u8) -> u32 {
    if code < 128 {
        u32::from(code)
    } else {
        u32::from((code & 15) | 16) << ((code >> 4 & 7) + 3)
    }
}

fn decode16(code: u16) -> u32 {
    if code < 0x8000 {
        u32::from(code)
    } else {
        u32::from((code & 0xfff) | 0x1000) << ((code >> 12 & 7) + 3)
    }
}

fn timeout(robustness: u8, interval: u8, response_ms: u32) -> Duration {
    let robustness = match robustness & 7 {
        0 => 2,
        n => u32::from(n),
    };
    let seconds = match interval {
        0 => 125,
        n => decode8(n),
    };
    Duration::from_secs(u64::from(robustness * seconds))
        + Duration::from_millis(u64::from(response_ms))
}

pub(super) fn interval(data: &[u8], v6: bool, alert: bool) -> Option<Duration> {
    if v6 {
        if data.len() < 24 || !ipv6_at(data, 8).is_unspecified() {
            return None;
        }
        let response = u16_at(data, 4);
        if data.len() == 24 {
            return Some(timeout(0, 0, u32::from(response)));
        }
        if data.len() < 28 || u16_at(data, 26) != 0 {
            return None;
        }
        Some(timeout(data[24], data[25], decode16(response)))
    } else {
        if data.len() < 8 || !ipv4_at(data, 4).is_unspecified() {
            return None;
        }
        if data.len() == 8 && data[1] == 0 {
            return Some(timeout(0, 0, 20_000));
        }
        if !alert {
            return None;
        }
        if data.len() == 8 {
            return Some(timeout(0, 0, 200 * u32::from(data[1])));
        }
        if data.len() < 12 || u16_at(data, 10) != 0 {
            return None;
        }
        Some(timeout(data[8], data[9], 200 * decode8(data[1])))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn general_query_deadlines_cover_legacy_and_extended_formats() {
        let mut igmp = [0; 16];
        assert_eq!(
            interval(&igmp[..8], false, false),
            Some(Duration::from_secs(270))
        );
        igmp[1] = 50;
        assert_eq!(
            interval(&igmp[..8], false, true),
            Some(Duration::from_secs(260))
        );
        assert_eq!(interval(&igmp[..8], false, false), None);
        igmp[1] = 20;
        igmp[8..10].copy_from_slice(&[3, 10]);
        assert_eq!(interval(&igmp, false, true), Some(Duration::from_secs(34)));
        let mut mld = [0; 32];
        mld[4..6].copy_from_slice(&3000_u16.to_be_bytes());
        assert_eq!(
            interval(&mld[..24], true, true),
            Some(Duration::from_secs(253))
        );
        mld[4..6].copy_from_slice(&2000_u16.to_be_bytes());
        mld[24..26].copy_from_slice(&[3, 10]);
        assert_eq!(interval(&mld, true, true), Some(Duration::from_secs(32)));

        assert_eq!([127, 128, 129, 255].map(decode8), [127, 128, 136, 31744]);
        assert_eq!(
            [32767, 32768, 32769, 65535].map(decode16),
            [32767, 32768, 32776, 8387584]
        );
    }
}
