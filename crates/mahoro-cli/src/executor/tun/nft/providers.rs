//! Live rule-provider address sets for nftables marked routing.

use std::sync::Arc;

use ipnet::IpNet;
use mahoro_core::{config::RawTun, tunnel::Tunnel};
use mahoro_net::interfaces::auto_route::TunRedirectMarks;
use serde_json::{Value, json};
use tokio::sync::{oneshot, watch};
use tokio::task::JoinHandle;

use super::{KernelTable, TABLE, UidExclusion, elements, warn};
use crate::executor::Live;

const SETS: [&str; 4] = [
    "inet4_route_address_set",
    "inet6_route_address_set",
    "inet4_route_exclude_address_set",
    "inet6_route_exclude_address_set",
];

type Snapshot = [Vec<IpNet>; 4];

pub(super) struct ProviderPlan {
    names: [Vec<String>; 2],
    families: [bool; 2],
    shared_exclusions: Vec<IpNet>,
    uid_exclusions: Vec<UidExclusion>,
    pub(super) marks: TunRedirectMarks,
}

impl ProviderPlan {
    pub(super) fn new(
        tun: &RawTun,
        families: [bool; 2],
        marks: TunRedirectMarks,
        tunnel: &Tunnel,
        uid_exclusions: Vec<UidExclusion>,
    ) -> Self {
        let names = [
            tun.route_address_set.clone(),
            tun.route_exclude_address_set.clone(),
        ];
        // A provider in both lists only refreshes the inclusion list after startup.
        let shared_exclusions = names[1]
            .iter()
            .filter(|name| names[0].contains(name))
            .flat_map(|name| prefixes(tunnel, name))
            .collect();
        Self {
            names,
            families,
            shared_exclusions,
            uid_exclusions,
            marks,
        }
    }

    pub(super) fn add_uid_exclusions(&self, commands: &mut Vec<Value>, chain: &str) {
        commands.extend(
            self.uid_exclusions
                .iter()
                .map(|exclude| exclude.rule(chain)),
        );
    }

    fn sets(&self) -> impl Iterator<Item = (usize, &'static str)> {
        SETS.into_iter()
            .enumerate()
            .filter(|(i, _)| !self.names[i / 2].is_empty() && self.families[i % 2])
    }

    pub(super) fn destinations(
        &self,
    ) -> impl Iterator<Item = (&'static str, &'static str, &'static str)> {
        self.sets()
            .map(|(i, name)| (["ip", "ip6"][i % 2], ["!=", "=="][i / 2], name))
    }

    pub(super) fn snapshot(&self, tunnel: &Tunnel) -> Snapshot {
        let mut result = Snapshot::default();
        for (group, names) in self.names.iter().enumerate() {
            for prefix in names
                .iter()
                .filter(|name| group == 0 || !self.names[0].contains(name))
                .flat_map(|name| prefixes(tunnel, name))
                .chain(
                    self.shared_exclusions
                        .iter()
                        .copied()
                        .filter(|_| group == 1),
                )
            {
                result[group * 2 + usize::from(prefix.addr().is_ipv6())].push(prefix);
            }
        }
        for (i, _) in self.sets() {
            result[i] = IpNet::aggregate(&result[i]);
            if i < 2 && result[i].is_empty() {
                result[i].push(["0.0.0.0/0", "::/0"][i].parse().expect("default prefix"));
            }
        }
        result
    }

    pub(super) fn install(&self, commands: &mut Vec<Value>, snapshot: &Snapshot) {
        for (i, name) in self.sets() {
            let kind = ["ipv4_addr", "ipv6_addr"][i % 2];
            commands.push(json!({"add":{"set":{
                "family":"inet","table":TABLE,"name":name,
                "type":kind,"flags":["interval"]
            }}}));
            add_elements(commands, name, &snapshot[i]);
        }
    }

    pub(super) fn watch(
        self,
        live: watch::Receiver<Arc<Live>>,
        updates: watch::Receiver<()>,
        snapshot: Snapshot,
        kernel: Arc<KernelTable>,
    ) -> ProviderUpdates {
        let (stop, done) = oneshot::channel();
        let task = tokio::spawn(self.run(live, updates, snapshot, kernel, done));
        ProviderUpdates { stop, task }
    }

    async fn run(
        self,
        mut live: watch::Receiver<Arc<Live>>,
        mut updates: watch::Receiver<()>,
        mut snapshot: Snapshot,
        kernel: Arc<KernelTable>,
        mut stop: oneshot::Receiver<()>,
    ) {
        loop {
            tokio::select! {
                biased;
                _ = &mut stop => break,
                event = live.changed() => {
                    if event.is_err() {
                        break;
                    }
                    updates = live.borrow_and_update().running.tunnel.rule_provider_updates();
                }
                event = updates.changed() => {
                    if event.is_err() {
                        break;
                    }
                }
            }
            let latest = self.snapshot(&live.borrow().running.tunnel);
            let mut commands = Vec::new();
            for (i, name) in self.sets() {
                if snapshot[i] != latest[i] {
                    commands
                        .push(json!({"flush":{"set":{"family":"inet","table":TABLE,"name":name}}}));
                    add_elements(&mut commands, name, &latest[i]);
                }
            }
            if commands.is_empty() {
                continue;
            }
            let kernel = kernel.clone();
            let result = tokio::task::spawn_blocking(move || {
                let active = kernel
                    .active
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                if *active {
                    kernel.backend.apply(&commands, true)?;
                }
                Ok::<_, String>(())
            })
            .await;
            match result {
                Ok(Ok(())) => snapshot = latest,
                Ok(Err(error)) => warn("update TUN nftables provider sets", &error),
                Err(error) => warn("update TUN nftables provider sets", &error.to_string()),
            }
        }
    }
}

pub(super) struct ProviderUpdates {
    stop: oneshot::Sender<()>,
    task: JoinHandle<()>,
}

impl ProviderUpdates {
    pub(super) async fn close(self) {
        let _ = self.stop.send(());
        let _ = self.task.await;
    }
}

fn prefixes(tunnel: &Tunnel, name: &str) -> Vec<IpNet> {
    tunnel
        .rule_providers()
        .get(name)
        .and_then(|provider| provider.ip_cidr_set())
        .map_or_else(Vec::new, |set| {
            set.ranges()
                .iter()
                .flat_map(|range| range.prefixes())
                .map(|prefix| {
                    IpNet::new(prefix.addr(), prefix.bits()).expect("validated provider prefix")
                })
                .collect()
        })
}

fn add_elements(commands: &mut Vec<Value>, name: &str, prefixes: &[IpNet]) {
    for batch in prefixes.chunks(1_000) {
        commands.push(json!({"add":{"element":{
            "family":"inet","table":TABLE,"name":name,"elem":elements(batch)
        }}}));
    }
}
