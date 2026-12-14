// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Validate IPv4 options and find unique zero-valued IPv4/IPv6 Router Alerts.

pub(super) fn ipv4_alert(mut options: &[u8]) -> Option<bool> {
    let (mut route, mut timestamp, mut alert) = (false, false, false);
    while let Some(&kind) = options.first() {
        if kind == 0 {
            return options.iter().all(|&b| b == 0).then_some(alert);
        }
        if kind == 1 {
            options = &options[1..];
            continue;
        }
        let length = usize::from(*options.get(1)?);
        if length < 2 {
            return None;
        }
        let option = options.get(..length)?;
        options = &options[length..];
        match kind {
            131 | 137 => return None,
            7 => {
                let pointer = usize::from(*option.get(2)?);
                if route || pointer < 4 || pointer <= length && pointer + 3 > length {
                    return None;
                }
                route = true;
            }
            68 => {
                let pointer = usize::from(*option.get(2)?);
                let flags = *option.get(3)?;
                let mode = flags & 15;
                let needed = if matches!(mode, 1 | 3) { 8 } else { 4 };
                if timestamp
                    || pointer < 5
                    || pointer <= length && pointer + needed - 1 > length
                    || pointer > length && mode != 3 && flags >> 4 == 15
                {
                    return None;
                }
                timestamp = true;
            }
            148 => {
                if alert || option[2..] != [0, 0] {
                    return None;
                }
                alert = true;
            }
            _ => {}
        }
    }
    Some(alert)
}

pub(super) fn ipv6_alert(packet: &[u8]) -> bool {
    if packet.len() < 48 || packet[6] != 0 {
        return false;
    }
    let size = (usize::from(packet[41]) + 1) * 8;
    let Some(mut options) = packet.get(42..40 + size) else {
        return false;
    };
    let mut alert = false;
    while let Some((&kind, tail)) = options.split_first() {
        if kind == 0 {
            options = tail;
            continue;
        }
        let Some((&length, data)) = tail.split_first() else {
            return false;
        };
        let size = usize::from(length);
        if size > data.len() {
            return false;
        }
        if kind == 5 {
            if alert || data[..size] != [0, 0] {
                return false;
            }
            alert = true;
        }
        options = &data[size..];
    }
    alert
}
