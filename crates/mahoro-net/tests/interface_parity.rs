#![cfg(any(target_os = "linux", target_os = "android"))]

use std::fmt::Write as _;
use std::path::Path;
use std::process::Command;

use getifs::Flags;
use mahoro_net::interfaces::{flush_interface_cache, interfaces};

#[test]
#[ignore = "requires the pinned Go interface probe and private network from interface-parity.py"]
fn interface_lookup_matches_pinned_mihomo() {
    let parent_namespace = std::env::var("MAHORO_IFACE_PARENT_NAMESPACE").unwrap();
    assert_ne!(
        std::fs::read_link("/proc/self/ns/net").unwrap(),
        Path::new(&parent_namespace),
        "test modifies addresses in a private network namespace"
    );
    let output = Command::new(std::env::var_os("MAHORO_IFACE_PROBE").unwrap())
        .output()
        .unwrap();
    assert!(output.status.success(), "{output:?}");
    let expected = String::from_utf8(output.stdout).unwrap();
    let actual = results();
    assert_eq!(actual, expected);
    println!(
        "{} pinned Mihomo interface comparisons passed",
        actual.lines().count()
    );
}

fn results() -> String {
    let table = interfaces().unwrap();
    #[cfg(target_os = "android")]
    if std::env::var("FORCE_ANET").is_ok_and(|value| value == "1") {
        assert!(table.by_name("down-peer").is_err());
        assert!(
            table
                .by_name("match-wide")
                .unwrap()
                .hardware_addr
                .is_empty()
        );
    }
    let mut output = String::new();
    for name in [
        "lo",
        "match-wide",
        "match-narrow",
        "match-down",
        "down-peer",
        "absent",
    ] {
        match table.by_name(name) {
            Ok(interface) => {
                assert!(
                    table
                        .entries()
                        .iter()
                        .any(|item| std::ptr::eq(item, interface))
                );
                let mut addresses = interface
                    .addresses
                    .iter()
                    .map(ToString::to_string)
                    .collect::<Vec<_>>();
                addresses.sort_unstable();
                let hardware = interface
                    .hardware_addr
                    .iter()
                    .map(|byte| format!("{byte:02x}"))
                    .collect::<String>();
                writeln!(
                    output,
                    "name {name} {} {} {} {hardware} [{}]",
                    interface.index,
                    interface.mtu,
                    interface.flags.contains(Flags::UP),
                    addresses.join(" ")
                )
                .unwrap();
            }
            Err(error) => writeln!(output, "name {name} {error}").unwrap(),
        }
    }
    for value in [
        "10.23.0.73",
        "10.23.0.86",
        "10.23.0.80",
        "10.23.0.2",
        "2001:db8:1::1",
        "2001:db8:1::fe",
        "192.0.2.77",
        "192.0.2.42",
        "::1",
    ] {
        let address = value.parse().unwrap();
        match table.by_address(address) {
            Ok(interface) => writeln!(output, "route {value} {}", interface.name).unwrap(),
            Err(error) => writeln!(output, "route {value} {error}").unwrap(),
        }
        writeln!(output, "local {value} {}", table.is_local_ip(address)).unwrap();
    }
    let wide = table.by_name("match-wide").unwrap();
    for (ipv6, destination) in [
        (false, ""),
        (false, "10.10.0.5"),
        (false, "169.254.23.78"),
        (true, ""),
        (true, "fe80::cafe"),
        (true, "2001:db8:2::88"),
    ] {
        let address = (!destination.is_empty()).then(|| destination.parse().unwrap());
        match wide.pick_address(ipv6, address) {
            Ok(prefix) => writeln!(output, "pick {ipv6} {destination} {prefix}").unwrap(),
            Err(error) => writeln!(output, "pick {ipv6} {destination} {error}").unwrap(),
        }
    }
    let narrow = table.by_name("match-narrow").unwrap();
    let error = narrow.pick_address(true, None).unwrap_err();
    writeln!(output, "missing {error}").unwrap();

    let status = Command::new("ip")
        .args(["addr", "add", "198.51.100.4/24", "dev", "match-wide"])
        .status()
        .unwrap();
    assert!(status.success(), "{status}");
    let address = "198.51.100.4".parse().unwrap();
    for flush in [false, true] {
        if flush {
            flush_interface_cache();
        }
        let local = interfaces().unwrap().is_local_ip(address);
        writeln!(output, "cache {flush} {local}").unwrap();
    }
    output
}
