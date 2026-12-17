// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

use super::*;
use crate::ETHERTYPE_IPV4;
use std::net::Ipv4Addr;

fn address(index: usize) -> IpAddr {
    IpAddr::V4(Ipv4Addr::from_bits(0xc000_0200 + index as u32))
}

#[test]
fn retry_uses_first_source_and_expires_relative_to_first_packet() {
    let mut cache = Neighbors::default();
    let now = Instant::now();
    let dest = address(9);
    let mut payload = [19; 24];
    assert!(
        cache
            .queue(address(1), dest, ETHERTYPE_IPV4, &payload, now)
            .unwrap()
    );
    payload[0] = 5;
    assert!(
        !cache
            .queue(address(2), dest, ETHERTYPE_IPV4, &payload, now)
            .unwrap()
    );
    assert!(cache.due(now + Duration::from_millis(999)).is_empty());
    for tick in 1..10 {
        let probes = cache.due(now + RETRY * tick);
        assert_eq!(probes.len(), 1);
        assert_eq!(probes[0].preferred, Some(address(1)));
        assert_eq!(probes[0].target, dest);
        assert_eq!(probes[0].unicast, None);
    }
    cache
        .queue(
            address(1),
            address(10),
            ETHERTYPE_IPV4,
            &payload,
            now + RETRY * 9,
        )
        .unwrap();
    assert_eq!(cache.due(now + EXPIRES).len(), 1);
    assert_eq!((cache.packets, cache.bytes), (1, 24));
    assert!(cache.learn(dest, Mac(4), true, now + EXPIRES).is_none());
    assert_eq!(
        cache
            .learn(address(10), Mac(6), true, now + EXPIRES)
            .unwrap()
            .packets,
        [payload]
    );
    assert_eq!((cache.packets, cache.bytes), (0, 0));
}

#[test]
fn stale_entries_remain_usable_until_three_unanswered_probes() {
    for target in [address(1), "2001:db8::4".parse().unwrap()] {
        let mut cache = Neighbors::default();
        let now = Instant::now();
        cache.learn(target, Mac(4), true, now);
        let stale = now + REACHABLE + Duration::from_secs(30);
        assert!(cache.due(stale).is_empty());
        assert_eq!(cache.lookup(target, stale), Some((Mac(4), false)));
        assert!(
            cache
                .due(stale + DELAY - Duration::from_nanos(1))
                .is_empty()
        );
        for tick in 0..3 {
            let t = stale + DELAY + RETRY * tick;
            let probes = cache.due(t);
            assert_eq!(probes.len(), 1);
            assert_eq!(probes[0].unicast, Some(Mac(4)));
            assert_eq!(cache.lookup(target, t), Some((Mac(4), false)));
        }
        assert!(cache.due(stale + DELAY + RETRY * 3).is_empty());
        assert!(cache.lookup(target, stale + DELAY + RETRY * 3).is_none());
    }
}

#[test]
fn override_and_refresh_replace_only_valid_unicast_neighbors() {
    let mut cache = Neighbors::default();
    let now = Instant::now();
    let dest = address(1);
    cache.learn(dest, Mac(4), true, now);
    cache.learn(dest, Mac(6), false, now);
    for mac in [Mac(0), Mac::BROADCAST, Mac(0x333300000001)] {
        cache.learn(dest, mac, true, now);
    }
    assert_eq!(cache.lookup(dest, now + REACHABLE), Some((Mac(4), false)));
    cache.learn(dest, Mac(6), true, now + REACHABLE);
    assert!(cache.due(now + REACHABLE + DELAY).is_empty());
    assert_eq!(
        cache.lookup(dest, now + REACHABLE + DELAY),
        Some((Mac(6), false))
    );
}

#[test]
fn oldest_neighbor_deadline_is_evicted_at_capacity() {
    let mut cache = Neighbors::default();
    let now = Instant::now();
    for i in 0..=MAX_NEIGHBORS {
        cache.learn(
            address(i),
            Mac(4),
            true,
            now + Duration::from_millis(i as u64),
        );
    }
    assert_eq!(cache.cache.len(), 4096);
    assert!(!cache.cache.contains_key(&address(0)));
    assert!(cache.cache.contains_key(&address(1)));
}

#[test]
fn queue_limits_are_independent_and_return_capacity_on_resolution() {
    let now = Instant::now();
    for (packet_size, per_address, destinations) in [(1024, 1024, 4), (20, 16384, 2)] {
        let mut cache = Neighbors::default();
        let data = vec![0; packet_size];
        for i in 1..=destinations {
            for n in 0..per_address {
                assert_eq!(
                    cache.queue(address(0), address(i), ETHERTYPE_IPV4, &data, now),
                    Ok(n == 0)
                );
            }
            assert_eq!(
                cache
                    .queue(address(0), address(i), ETHERTYPE_IPV4, &data, now)
                    .unwrap_err(),
                "ZeroTier unresolved neighbor destination queue is full"
            );
        }
        assert_eq!(
            cache
                .queue(address(0), address(99), ETHERTYPE_IPV4, &data, now)
                .unwrap_err(),
            "ZeroTier unresolved neighbor queue is full"
        );
        let resolved = cache.learn(address(1), Mac(4), true, now).unwrap();
        assert_eq!(resolved.packets.len(), per_address);
        assert!(
            cache
                .queue(address(0), address(99), ETHERTYPE_IPV4, &data, now)
                .unwrap()
        );
        assert!(cache.due(now + EXPIRES).is_empty());
        assert_eq!((cache.bytes, cache.packets), (0, 0));
    }
    let mut cache = Neighbors::default();
    for i in 0..256 {
        cache
            .queue(address(0), address(i), ETHERTYPE_IPV4, &[0; 20], now)
            .unwrap();
    }
    assert_eq!(
        cache
            .queue(address(0), address(256), ETHERTYPE_IPV4, &[0; 20], now)
            .unwrap_err(),
        "too many unresolved ZeroTier neighbor destinations"
    );
}
