// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

use mahoro_zerotier_bonding::Options;
use serde_json::{Value, json};

// Float fields in encoding/json drop a trailing .0 without rounding.
fn go_number(n: f64) -> Value {
    serde_json::from_str(&n.to_string()).unwrap()
}

pub fn wire<T: Copy>(o: &Options<T>, ns: impl Fn(T) -> i64) -> Value {
    let q = o.quality;
    let links = o
        .links
        .iter()
        .map(|l| {
            json!({
                "Name": l.name, "LocalSockets": l.local_sockets, "Capacity": l.capacity,
                "IPPreference": l.ip_preference, "Mode": l.mode.to_string(),
                "Disabled": l.disabled, "FailoverTo": l.failover_to
            })
        })
        .collect::<Vec<_>>();
    json!({
        "FailoverInterval": ns(o.failover_interval),
        "UpDelay": ns(o.up_delay), "DownDelay": ns(o.down_delay),
        "PacketsPerLink": o.packets_per_link,
        "LinkSelectMethod": o.link_select_method.to_string(), "Links": links,
        "Quality": {
            "LatencyMax": ns(q.latency_max), "JitterMax": ns(q.jitter_max),
            "PacketLossMax": go_number(q.packet_loss_max),
            "PacketErrorMax": go_number(q.packet_error_max),
            "LatencyWeight": go_number(q.latency_weight),
            "JitterWeight": go_number(q.jitter_weight),
            "PacketLossWeight": go_number(q.packet_loss_weight),
            "PacketErrorWeight": go_number(q.packet_error_weight)
        }
    })
}
