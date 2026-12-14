// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

mod common;
use common::Oracle;
use serde_json::{Value, json};
use std::time::Duration;
use zerotier_bonding_rs::{Link, LinkMode, LinkSelectMethod, Options, Policy, Quality};

#[test]
fn default_limits_and_zero_run_have_distinct_semantics() {
    let mut o = Options::default().normalize().unwrap();
    assert_eq!(o.failover_interval, Duration::from_secs(5));
    assert_eq!(o.packets_per_link, Some(64));
    assert_eq!(o.quality.jitter_max, Duration::from_millis(100));
    o.packets_per_link = Some(0);
    assert_eq!(o.normalize().unwrap().packets_per_link, Some(0));
    assert_eq!("".parse::<Policy>(), Ok(Policy::None));
    assert_eq!("".parse::<LinkSelectMethod>(), Ok(LinkSelectMethod::Always));
    assert!("".parse::<LinkMode>().is_err());
}

#[test]
fn invalid_failover_and_nonunique_sockets_are_rejected() {
    let mut o = Options::<i64>::default();
    o.links.push(Link {
        name: " a ".into(),
        local_sockets: vec![1],
        failover_to: "b".into(),
        ..Link::default()
    });
    assert!(o.clone().normalize_nanos().is_err());
    o.links.push(Link {
        name: "b".into(),
        local_sockets: vec![1],
        ..Link::default()
    });
    assert!(o.clone().normalize_nanos().is_err());
    o.links[1].local_sockets[0] = 2;
    assert_eq!(o.normalize_nanos().unwrap().links[0].name, "a");
}

fn parsed<T: std::str::FromStr<Err = String> + Default + ToString>(text: &str) -> (String, String) {
    match text.parse::<T>() {
        Ok(v) => (v.to_string(), String::new()),
        Err(e) => (T::default().to_string(), e),
    }
}

#[test]
#[ignore = "requires the pinned Go fixture"]
fn names_diagnostics_and_text_errors() {
    let mut go = Oracle::new();
    let words = [
        "",
        "none",
        "active-backup",
        "broadcast",
        "balance-rr",
        "balance-xor",
        "balance-aware",
        "always",
        "better",
        "failure",
        "optimize",
        "primary",
        "spare",
        " Always",
        "\0\n\t\"\\",
        "\x07\x08\x0b\x0c\r\x7f",
        "\u{85}\u{a0}\u{200d}\u{2028}\u{e000}\u{100000}",
        "链路✓",
        "NONE",
        "primary ",
    ];
    for code in 0..=u8::MAX {
        let text = words[usize::from(code) % words.len()];
        let (p, pe) = parsed::<Policy>(text);
        let (m, me) = parsed::<LinkSelectMethod>(text);
        let (l, le) = parsed::<LinkMode>(text);
        go.check(
            json!({"Kind":"text","Text":text,"Code":code}),
            json!([
                p,
                pe,
                m,
                me,
                l,
                le,
                Policy::from(code).to_string(),
                LinkSelectMethod::from(code).to_string(),
                LinkMode::from(code).to_string()
            ]),
        );
    }
    go.finish();
}

// Float fields in encoding/json drop a trailing .0 without rounding.
fn go_number(n: f64) -> Value {
    serde_json::from_str(&n.to_string()).unwrap()
}

fn wire<T: Copy>(o: &Options<T>, ns: impl Fn(T) -> i64) -> Value {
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

fn check(go: &mut Oracle, raw: Options<i64>) {
    let mut request = json!({"Kind":"options","Options":wire(&raw,|x|x)});
    if let LinkSelectMethod::Unknown(code) = raw.link_select_method {
        request["Method"] = json!(code);
        request["Options"]["LinkSelectMethod"] = json!("always");
    }
    if let Some(LinkMode::Unknown(code)) = raw.links.first().map(|l| l.mode) {
        request["Mode"] = json!(code);
        request["Options"]["Links"][0]["Mode"] = json!("primary");
    }
    let expected = match raw.normalize_nanos() {
        Err(message) => json!(message),
        Ok(normalized) => wire(&normalized, |d| d.as_nanos() as i64),
    };
    go.check(request, expected);
}

#[test]
#[ignore = "requires the pinned Go fixture"]
fn validation_and_normalization() {
    let mut go = Oracle::new();
    for n in [i64::MIN, -1, 0, 1, 499_999_999, 500_000_000, i64::MAX] {
        check(
            &mut go,
            Options {
                failover_interval: n,
                ..Default::default()
            },
        );
        check(
            &mut go,
            Options {
                up_delay: n,
                ..Default::default()
            },
        );
        check(
            &mut go,
            Options {
                down_delay: n,
                ..Default::default()
            },
        );
        check(
            &mut go,
            Options {
                quality: Quality {
                    latency_max: n,
                    ..Default::default()
                },
                ..Default::default()
            },
        );
        check(
            &mut go,
            Options {
                quality: Quality {
                    jitter_max: n,
                    ..Default::default()
                },
                ..Default::default()
            },
        );
    }
    for n in [-1, 0, 1, 64, 65535, 65536, i64::MAX] {
        check(
            &mut go,
            Options {
                packets_per_link: Some(n),
                ..Default::default()
            },
        );
    }
    for n in [-1.0, 0.0, 0.25, 0.99, 0.999, 1.0, 1.009, 1.01] {
        for quality in [
            Quality {
                packet_loss_max: n,
                ..Default::default()
            },
            Quality {
                packet_error_max: n,
                ..Default::default()
            },
            Quality {
                latency_weight: n,
                ..Default::default()
            },
            Quality {
                jitter_weight: n,
                packet_error_weight: 1.0 - n,
                ..Default::default()
            },
            Quality {
                latency_weight: n,
                packet_loss_weight: -n,
                ..Default::default()
            },
        ] {
            check(
                &mut go,
                Options {
                    quality,
                    ..Default::default()
                },
            );
        }
    }
    let a = Link {
        name: "\u{a0}a ".into(),
        local_sockets: vec![-1, 1],
        ..Default::default()
    };
    let b = Link {
        name: "b".into(),
        local_sockets: vec![2],
        capacity: u32::MAX,
        disabled: true,
        ..Default::default()
    };
    for n in 0..=u8::MAX {
        check(
            &mut go,
            Options {
                links: vec![Link {
                    ip_preference: n,
                    ..a.clone()
                }],
                ..Default::default()
            },
        );
        check(
            &mut go,
            Options {
                link_select_method: n.into(),
                ..Default::default()
            },
        );
        check(
            &mut go,
            Options {
                links: vec![Link {
                    mode: n.into(),
                    ..a.clone()
                }],
                ..Default::default()
            },
        );
    }
    for link in [
        Link {
            name: " ".into(),
            ..a.clone()
        },
        Link {
            name: "b ".into(),
            ..a.clone()
        },
        Link {
            local_sockets: vec![],
            ..a.clone()
        },
        Link {
            local_sockets: vec![2],
            ..a.clone()
        },
        Link {
            local_sockets: vec![1, 1],
            ..a.clone()
        },
        Link {
            failover_to: "b".into(),
            ..a.clone()
        },
        Link {
            failover_to: " b".into(),
            ..a.clone()
        },
        Link {
            mode: LinkMode::Spare,
            failover_to: "b".into(),
            ..a
        },
    ] {
        check(
            &mut go,
            Options {
                links: vec![link, b.clone()],
                ..Default::default()
            },
        );
    }
    go.finish();
}
