//! Mode dispatch, FakeIP/hosts mapping, and rule-table / sub-rule evaluation.

use std::cell::RefCell;
use std::collections::HashSet;
use std::io;
use std::net::IpAddr;
use std::sync::Arc;
use std::sync::atomic::Ordering;

use mahoro_common::conn_trace::TraceStage;
use mahoro_common::constant::{DnsMode, FindProcessMode, TunnelMode};
use mahoro_common::metadata::{InboundType, Metadata, Network};
use mahoro_common::notes;
use mahoro_dns::hosts::HostValue;
use mahoro_dns::resolver::{DnsResolver, IpFamily, QueryInitiator, with_query_initiator};
use mahoro_outbound::adapter::{ProxyAdapter, ProxyType};
use mahoro_outbound::outbound::DirectAdapter;
use mahoro_rules::rule::{
    CompiledRuleTable, Rule, RuleMatchHelper, RuleRef, RuleWrapper, now_unix_secs,
};

use crate::process::find_process;

use super::{MatchOutcome, Tunnel};

fn set_hosts_destination(metadata: &mut Metadata, destination: HostValue) {
    metadata.dst_ip = destination.ip().map(|ip| ip.to_canonical());
    metadata.dst_ip_scope = match destination {
        HostValue::ScopedIpv6(scope) => Some(scope),
        _ => None,
    };
}

impl MatchOutcome {
    fn from_rule(adapter: Arc<dyn ProxyAdapter>, rule: &RuleRef, index: usize) -> Self {
        notes::number("rule", rule.rule_type().as_str(), (index + 1) as u64);
        let (rule_name, rule_payload) = if mahoro_outbound::adapter::tracking_details() {
            (
                rule.rule_type().as_str().to_owned(),
                rule.payload().to_owned(),
            )
        } else {
            (String::new(), String::new())
        };
        Self {
            adapter,
            rule_name,
            rule_payload,
        }
    }
}

// 试匹配在实际胜出的分支记录位置，不能按规则正文反查：禁用项和相同规则仍占序号。
pub(super) struct RuleProbe {
    pub(super) mode: TunnelMode,
    pub(super) index: usize,
    pub(super) total: Option<usize>,
    pub(super) lookup: bool,
    pub(super) supplied_process: bool,
    pub(super) explain: bool,
    pub(super) unknown: Option<&'static str>,
}

impl RuleProbe {
    pub(super) fn new(mode: TunnelMode) -> Self {
        Self {
            mode,
            index: 0,
            total: None,
            lookup: true,
            supplied_process: false,
            explain: false,
            unknown: None,
        }
    }

    fn skip_lookup(probe: &mut Option<&mut Self>, reason: &'static str) -> bool {
        if let Some(probe) = probe
            && !probe.lookup
        {
            notes::mark("unknown", reason);
            probe.unknown = Some(reason);
            return true;
        }
        false
    }
}

#[derive(Clone, Copy)]
enum RuleLookup {
    Destination,
    Process,
}

fn find_proxy_in_chain(
    adapter: &Arc<dyn ProxyAdapter>,
    metadata: &Metadata,
    kinds: &[ProxyType],
) -> Option<Arc<dyn ProxyAdapter>> {
    if kinds.contains(&adapter.proxy_type()) {
        return Some(Arc::clone(adapter));
    }
    let mut current = adapter.unwrap_member(metadata)?;
    loop {
        if kinds.contains(&current.proxy_type()) {
            return Some(current);
        }
        current = current.unwrap_member(metadata)?;
    }
}

impl Tunnel {
    /// Evaluates routing mode & rules against `metadata` and resolves the target [`ProxyAdapter`].
    pub async fn match_proxy(&self, metadata: &mut Metadata) -> MatchOutcome {
        Self::apply_dns_mapping(&self.resolver, metadata);
        self.match_proxy_for_destination(metadata, None).await
    }

    pub(crate) async fn match_inbound(&self, metadata: &mut Metadata) -> io::Result<MatchOutcome> {
        self.route_inbound(metadata, None).await
    }

    pub(super) async fn route_inbound(
        &self,
        metadata: &mut Metadata,
        mut probe: Option<&mut RuleProbe>,
    ) -> io::Result<MatchOutcome> {
        if !metadata.special_proxy.is_empty() {
            let adapter = self.get_proxy(&metadata.special_proxy).ok_or_else(|| {
                io::Error::other(format!("proxy {} not found", metadata.special_proxy))
            })?;
            if probe.is_none() {
                mahoro_common::conn_trace::record_with(|| TraceStage::RuleMatch {
                    mode: "special_proxy",
                    rule_index: None,
                    sub_rule: None,
                    rule_type: None,
                    rule_payload: None,
                    target: adapter.name().to_owned(),
                    action: "match",
                });
            }
            notes::proxy("forced", adapter.name());
            return Ok(MatchOutcome {
                adapter,
                rule_name: String::new(),
                rule_payload: String::new(),
            });
        }
        let matched = self
            .match_proxy_for_destination(metadata, probe.as_deref_mut())
            .await;
        if probe.is_none_or(|probe| probe.unknown.is_none()) {
            notes::proxy("policy", matched.adapter.name());
        }
        Ok(matched)
    }

    pub(super) async fn match_proxy_for_destination(
        &self,
        metadata: &mut Metadata,
        mut probe: Option<&mut RuleProbe>,
    ) -> MatchOutcome {
        if !metadata.host.is_empty()
            && let Some(destination) = self.resolver.host_override(&metadata.host)
            && destination.ip().is_some()
        {
            let override_ip = destination.ip().map(|ip| ip.to_canonical());
            set_hosts_destination(metadata, destination);
            notes::mark("mapping", "hosts");
            if probe.is_some() {
                metadata.dns_mode = DnsMode::Hosts;
            } else {
                mahoro_common::conn_trace::record_with(|| TraceStage::Hosts {
                    outcome: "override",
                    host: Some(metadata.host.clone()),
                    dst_ip: override_ip.map(|ip| ip.to_string()),
                });
            }
        }
        let process_mode = self.find_process_mode.load(Ordering::Acquire);
        let mut process_pending = (mahoro_net::process::SUPPORTED
            || cfg!(feature = "android-cmfa"))
            && metadata.inbound_type != InboundType::Inner
            && process_mode != FindProcessMode::Off as u8;
        if probe.as_ref().is_some_and(|p| p.supplied_process) {
            process_pending = false;
        }
        if process_pending
            && process_mode == FindProcessMode::Always as u8
            && probe.as_ref().is_none_or(|p| p.lookup)
        {
            find_process(metadata).await;
            process_pending = false;
        }
        let direct = || {
            self.get_proxy("DIRECT")
                .unwrap_or_else(|| Arc::new(DirectAdapter::new()))
        };

        match probe
            .as_ref()
            .map_or_else(|| self.mode(), |probe| probe.mode)
        {
            TunnelMode::Direct => {
                let adapter = direct();
                if probe.is_none() {
                    mahoro_common::conn_trace::record_with(|| TraceStage::RuleMatch {
                        mode: "direct",
                        rule_index: None,
                        sub_rule: None,
                        rule_type: None,
                        rule_payload: None,
                        target: adapter.name().to_owned(),
                        action: "match",
                    });
                }
                MatchOutcome {
                    adapter,
                    rule_name: String::new(),
                    rule_payload: String::new(),
                }
            }
            TunnelMode::Global => {
                let global = self.get_proxy("GLOBAL").unwrap_or_else(direct);
                if probe.is_none() {
                    mahoro_common::conn_trace::record_with(|| TraceStage::RuleMatch {
                        mode: "global",
                        rule_index: None,
                        sub_rule: None,
                        rule_type: None,
                        rule_payload: None,
                        target: global.name().to_owned(),
                        action: "match",
                    });
                }
                MatchOutcome {
                    adapter: global,
                    rule_name: String::new(),
                    rule_payload: String::new(),
                }
            }
            TunnelMode::Rule => {
                let mut rematched: Option<HashSet<String>> = None;
                loop {
                    let sub_rules = if self.sub_rules.is_empty() {
                        None
                    } else {
                        self.sub_rules.get(&metadata.special_rules)
                    };
                    if let Some(probe) = probe.as_deref_mut() {
                        probe.index = 0;
                        probe.total = sub_rules.map(Vec::len);
                    }
                    let matched = if let Some(rules) = sub_rules {
                        self.match_rule_list(
                            metadata,
                            rules
                                .iter()
                                .enumerate()
                                .map(|(index, rule)| (index, rule, None)),
                            &mut process_pending,
                            probe.as_deref_mut(),
                        )
                        .await
                    } else {
                        let table = self.rules.load();
                        self.match_compiled_rules(
                            metadata,
                            &table,
                            &mut process_pending,
                            probe.as_deref_mut(),
                        )
                        .await
                    };
                    let Some(matched) = matched else {
                        let adapter = direct();
                        if probe.is_none() {
                            mahoro_common::conn_trace::record_with(|| TraceStage::RuleMatch {
                                mode: "rule",
                                rule_index: None,
                                sub_rule: (!metadata.special_rules.is_empty())
                                    .then(|| metadata.special_rules.clone()),
                                rule_type: None,
                                rule_payload: None,
                                target: adapter.name().to_owned(),
                                action: "default_direct",
                            });
                        }
                        return MatchOutcome {
                            adapter,
                            rule_name: String::new(),
                            rule_payload: String::new(),
                        };
                    };
                    let Some(target) = matched.adapter.rematch_target() else {
                        return matched;
                    };
                    if !rematched
                        .get_or_insert_with(HashSet::new)
                        .insert(matched.adapter.name().to_owned())
                    {
                        return matched;
                    }
                    if let Some(name) = &target.name {
                        metadata.rematch_name.clone_from(name);
                    }
                    if let Some(sub_rule) = &target.sub_rule {
                        metadata.special_rules.clone_from(sub_rule);
                    }
                }
            }
        }
    }

    async fn resolve_rule_host(&self, host: &str) -> Option<IpAddr> {
        // Keep the upstream race out of every idle relay's future, including
        // the overwhelmingly common no-lookup path.
        Box::pin(with_query_initiator(
            QueryInitiator::Rule,
            self.resolver.resolve_real_ip(host),
        ))
        .await
        .ok()
        .and_then(|result| result.choose_ip(IpFamily::V4))
    }

    async fn match_compiled_rules(
        &self,
        metadata: &mut Metadata,
        table: &CompiledRuleTable,
        process_pending: &mut bool,
        mut probe: Option<&mut RuleProbe>,
    ) -> Option<MatchOutcome> {
        let rules = table.rules();
        if let Some(probe) = probe.as_deref_mut() {
            probe.total = Some(rules.len());
            if probe.explain {
                let disabled = rules.iter().filter(|rule| rule.is_disabled()).count();
                notes::number("rules", "disabled", disabled as u64);
            }
        }
        if rules.is_empty() {
            return None;
        }
        if !table.is_indexed() {
            return self
                .match_rule_list(
                    metadata,
                    rules
                        .iter()
                        .enumerate()
                        .filter(|(_, rule)| !rule.is_disabled())
                        .map(|(index, rule)| (index, rule.unwrap_inner(), Some(rule.as_ref()))),
                    process_pending,
                    probe,
                )
                .await;
        }

        let now = probe.is_none().then(now_unix_secs);
        let fallback = table.fallback();
        let mut resolution = None;
        let mut start_idx = 0usize;
        let mut fb_pos = 0usize;

        let record_misses = |from: usize, to: usize| {
            let Some(now) = now else { return };
            if from == 0 {
                table.record_prefix_misses(to, now);
            } else {
                for rule in &rules[from..to] {
                    if !rule.is_disabled() {
                        rule.add_misses(1, now);
                    }
                }
            }
        };

        while start_idx < rules.len() {
            let mut best_indexed = table.first_indexed_match(metadata, start_idx);
            while fb_pos < fallback.len() && fallback[fb_pos] < start_idx {
                fb_pos += 1;
            }

            let mut winner: Option<(usize, String)> = None;
            while let Some(&idx) = fallback.get(fb_pos) {
                if best_indexed.is_some_and(|best| idx >= best) {
                    break;
                }
                fb_pos += 1;
                let wrapper = &rules[idx];
                if wrapper.is_disabled() {
                    continue;
                }
                let had_dst_ip = metadata.dst_ip.is_some();
                let (matched, adapter_name) = loop {
                    let (matched, adapter, lookup) = self.evaluate_rule(
                        wrapper.unwrap_inner(),
                        metadata,
                        resolution,
                        *process_pending,
                    );
                    match lookup {
                        Some(RuleLookup::Destination) => {
                            if RuleProbe::skip_lookup(&mut probe, "dns") {
                                return None;
                            }
                            resolution = Some(self.resolve_rule_host(&metadata.host).await);
                        }
                        Some(RuleLookup::Process) => {
                            if RuleProbe::skip_lookup(&mut probe, "process") {
                                return None;
                            }
                            *process_pending = false;
                            find_process(metadata).await;
                        }
                        None => break (matched, adapter),
                    }
                };
                if matched {
                    winner = Some((idx, adapter_name));
                    break;
                }
                if !had_dst_ip
                    && let Some(ip) = metadata.dst_ip
                    && let Some(ip_hit) = table.first_dst_ip_match(ip, idx + 1)
                {
                    best_indexed = Some(best_indexed.map_or(ip_hit, |prev| prev.min(ip_hit)));
                }
            }

            let (win_idx, adapter_name) = if let Some((idx, name)) = &winner {
                (*idx, name.as_str())
            } else if let Some(idx) = best_indexed {
                (idx, rules[idx].adapter())
            } else {
                if let Some(now) = now {
                    if start_idx == 0 {
                        table.record_first_outcome(rules.len(), now);
                    } else {
                        record_misses(start_idx, rules.len());
                    }
                }
                return None;
            };

            if let Some(now) = now {
                if start_idx == 0 {
                    table.record_first_outcome(win_idx, now);
                } else {
                    record_misses(start_idx, win_idx);
                    rules[win_idx].record_hit_at(now);
                }
            }

            if let Some(adapter) = self.get_proxy(adapter_name) {
                let rule = rules[win_idx].unwrap_inner();
                let adapter = match find_proxy_in_chain(
                    &adapter,
                    metadata,
                    &[ProxyType::Pass, ProxyType::Rematch],
                ) {
                    Some(action) if action.proxy_type() == ProxyType::Pass => {
                        if probe.is_none() {
                            mahoro_common::conn_trace::record_with(|| TraceStage::RuleMatch {
                                mode: "rule",
                                rule_index: Some(win_idx),
                                sub_rule: None,
                                rule_type: Some(rule.rule_type().as_str().to_owned()),
                                rule_payload: Some(rule.payload().to_owned()),
                                target: adapter_name.to_owned(),
                                action: "pass",
                            });
                        }
                        start_idx = win_idx + 1;
                        continue;
                    }
                    Some(action) => {
                        if probe.is_none() {
                            mahoro_common::conn_trace::record_with(|| TraceStage::RuleMatch {
                                mode: "rule",
                                rule_index: Some(win_idx),
                                sub_rule: None,
                                rule_type: Some(rule.rule_type().as_str().to_owned()),
                                rule_payload: Some(rule.payload().to_owned()),
                                target: action.name().to_owned(),
                                action: "rematch",
                            });
                        }
                        action
                    }
                    None if metadata.network == Network::Udp && !adapter.support_udp() => {
                        if probe.is_none() {
                            mahoro_common::conn_trace::record_with(|| TraceStage::RuleMatch {
                                mode: "rule",
                                rule_index: Some(win_idx),
                                sub_rule: None,
                                rule_type: Some(rule.rule_type().as_str().to_owned()),
                                rule_payload: Some(rule.payload().to_owned()),
                                target: adapter_name.to_owned(),
                                action: "udp_unsupported_skip",
                            });
                        }
                        start_idx = win_idx + 1;
                        continue;
                    }
                    None => {
                        if probe.is_none() {
                            mahoro_common::conn_trace::record_with(|| TraceStage::RuleMatch {
                                mode: "rule",
                                rule_index: Some(win_idx),
                                sub_rule: None,
                                rule_type: Some(rule.rule_type().as_str().to_owned()),
                                rule_payload: Some(rule.payload().to_owned()),
                                target: adapter.name().to_owned(),
                                action: "match",
                            });
                        }
                        adapter
                    }
                };
                if let Some(probe) = probe {
                    probe.index = win_idx + 1;
                }
                return Some(MatchOutcome::from_rule(adapter, rule, win_idx));
            }

            start_idx = win_idx + 1;
        }
        None
    }

    async fn match_rule_list<'a>(
        &self,
        metadata: &mut Metadata,
        rules: impl Iterator<Item = (usize, &'a RuleRef, Option<&'a RuleWrapper>)>,
        process_pending: &mut bool,
        mut probe: Option<&mut RuleProbe>,
    ) -> Option<MatchOutcome> {
        let now = probe.is_none().then(now_unix_secs);
        let mut resolution = None;
        for (index, rule, wrapper) in rules {
            let (matched, adapter_name) = loop {
                let (matched, adapter, lookup) =
                    self.evaluate_rule(rule, metadata, resolution, *process_pending);
                match lookup {
                    Some(RuleLookup::Destination) => {
                        if RuleProbe::skip_lookup(&mut probe, "dns") {
                            return None;
                        }
                        resolution = Some(self.resolve_rule_host(&metadata.host).await);
                    }
                    Some(RuleLookup::Process) => {
                        if RuleProbe::skip_lookup(&mut probe, "process") {
                            return None;
                        }
                        *process_pending = false;
                        find_process(metadata).await;
                    }
                    None => break (matched, adapter),
                }
            };
            if let (Some(wrapper), Some(now)) = (wrapper, now) {
                wrapper.record_match_at(matched, now);
            }
            if matched && let Some(adapter) = self.get_proxy(&adapter_name) {
                let sub_rule_name =
                    (!metadata.special_rules.is_empty()).then_some(metadata.special_rules.as_str());
                let adapter = match find_proxy_in_chain(
                    &adapter,
                    metadata,
                    &[ProxyType::Pass, ProxyType::Rematch],
                ) {
                    Some(action) if action.proxy_type() == ProxyType::Pass => {
                        if probe.is_none() {
                            mahoro_common::conn_trace::record_with(|| TraceStage::RuleMatch {
                                mode: "rule",
                                rule_index: Some(index),
                                sub_rule: sub_rule_name.map(str::to_owned),
                                rule_type: Some(rule.rule_type().as_str().to_owned()),
                                rule_payload: Some(rule.payload().to_owned()),
                                target: adapter_name.clone(),
                                action: "pass",
                            });
                        }
                        continue;
                    }
                    Some(action) => {
                        if probe.is_none() {
                            mahoro_common::conn_trace::record_with(|| TraceStage::RuleMatch {
                                mode: "rule",
                                rule_index: Some(index),
                                sub_rule: sub_rule_name.map(str::to_owned),
                                rule_type: Some(rule.rule_type().as_str().to_owned()),
                                rule_payload: Some(rule.payload().to_owned()),
                                target: action.name().to_owned(),
                                action: "rematch",
                            });
                        }
                        action
                    }
                    None if metadata.network == Network::Udp && !adapter.support_udp() => {
                        if probe.is_none() {
                            mahoro_common::conn_trace::record_with(|| TraceStage::RuleMatch {
                                mode: "rule",
                                rule_index: Some(index),
                                sub_rule: sub_rule_name.map(str::to_owned),
                                rule_type: Some(rule.rule_type().as_str().to_owned()),
                                rule_payload: Some(rule.payload().to_owned()),
                                target: adapter_name.clone(),
                                action: "udp_unsupported_skip",
                            });
                        }
                        continue;
                    }
                    None => {
                        if probe.is_none() {
                            mahoro_common::conn_trace::record_with(|| TraceStage::RuleMatch {
                                mode: "rule",
                                rule_index: Some(index),
                                sub_rule: sub_rule_name.map(str::to_owned),
                                rule_type: Some(rule.rule_type().as_str().to_owned()),
                                rule_payload: Some(rule.payload().to_owned()),
                                target: adapter.name().to_owned(),
                                action: "match",
                            });
                        }
                        adapter
                    }
                };
                if let Some(probe) = probe {
                    probe.index = index + 1;
                }
                return Some(MatchOutcome::from_rule(adapter, rule, index));
            }
        }
        None
    }

    pub(crate) fn apply_dns_mapping(resolver: &DnsResolver, metadata: &mut Metadata) {
        if !metadata.host.is_empty() {
            if let Some(alias) = resolver.host_alias(&metadata.host) {
                metadata.host = alias;
                notes::mark("mapping", "alias");
                mahoro_common::conn_trace::record_with(|| TraceStage::Hosts {
                    outcome: "alias",
                    host: Some(metadata.host.clone()),
                    dst_ip: None,
                });
                if let Some(flow) = mahoro_common::conn_trace::current() {
                    flow.update_destination(&metadata.host, metadata.dst_ip, metadata.dst_port);
                }
            }
            return;
        }
        if let Some(dst_ip) = metadata.dst_ip
            && let Some(host) = resolver.mapped_host(dst_ip)
        {
            metadata.host = host;
            if resolver.is_fakeip(dst_ip) {
                metadata.dns_mode = DnsMode::FakeIp;
                notes::mark("mapping", "fake-ip");
                metadata.dst_ip = None;
                metadata.dst_ip_scope = None;
                mahoro_common::conn_trace::record_with(|| TraceStage::FakeIp {
                    outcome: "hit",
                    host: Some(metadata.host.clone()),
                    dns_mode: Some("fake-ip"),
                });
                if let Some(flow) = mahoro_common::conn_trace::current() {
                    flow.update_destination(&metadata.host, metadata.dst_ip, metadata.dst_port);
                }
            } else {
                metadata.dns_mode = DnsMode::Mapping;
                notes::mark("mapping", "redir-host");
                mahoro_common::conn_trace::record_with(|| TraceStage::FakeIp {
                    outcome: "mapping",
                    host: Some(metadata.host.clone()),
                    dns_mode: Some("redir-host"),
                });
                match resolver.host_override(&metadata.host) {
                    Some(HostValue::Domain(host)) => {
                        metadata.host = host;
                        mahoro_common::conn_trace::record_with(|| TraceStage::Hosts {
                            outcome: "alias",
                            host: Some(metadata.host.clone()),
                            dst_ip: None,
                        });
                    }
                    Some(destination) => {
                        let override_ip = destination.ip().map(|ip| ip.to_canonical());
                        set_hosts_destination(metadata, destination);
                        mahoro_common::conn_trace::record_with(|| TraceStage::Hosts {
                            outcome: "override",
                            host: Some(metadata.host.clone()),
                            dst_ip: override_ip.map(|ip| ip.to_string()),
                        });
                    }
                    None => {}
                }
                if let Some(flow) = mahoro_common::conn_trace::current() {
                    flow.update_destination(&metadata.host, metadata.dst_ip, metadata.dst_port);
                }
            }
        }
    }

    fn evaluate_rule(
        &self,
        rule: &RuleRef,
        metadata: &mut Metadata,
        resolution: Option<Option<IpAddr>>,
        process_pending: bool,
    ) -> (bool, String, Option<RuleLookup>) {
        let deferred = RefCell::new(None);
        let defer = |lookup, metadata: &Metadata| {
            deferred
                .borrow_mut()
                .get_or_insert_with(|| (lookup, metadata.clone()));
        };
        let mut resolve_ip = |metadata: &mut Metadata| {
            if metadata.dst_ip.is_none() && !metadata.host.is_empty() {
                match resolution {
                    Some(ip) => metadata.dst_ip = ip,
                    None => defer(RuleLookup::Destination, metadata),
                }
            }
        };
        let mut resolve_process = |metadata: &mut Metadata| defer(RuleLookup::Process, metadata);
        let match_rule_set =
            |name: &str, metadata: &mut Metadata, helper: &mut RuleMatchHelper<'_>| {
                self.rule_providers
                    .get(name)
                    .is_some_and(|provider| provider.matches(metadata, helper))
            };
        let mut helper = RuleMatchHelper {
            resolve_ip: Some(&mut resolve_ip),
            check_pass_rule: Some(&|name, metadata| {
                self.get_proxy(name).is_some_and(|proxy| {
                    find_proxy_in_chain(&proxy, metadata, &[ProxyType::PassRule]).is_some()
                })
            }),
            match_rule_set: Some(&match_rule_set),
            match_geosite: Some(&|site, domain| {
                self.geo
                    .as_ref()
                    .is_some_and(|geo| geo.sites.matches(site, domain))
            }),
            match_geoip: Some(&|country, metadata, source| {
                self.geo
                    .as_ref()
                    .is_some_and(|geo| geo.ips.matches(country, metadata, source))
            }),
            match_asn: Some(&|asn, metadata, source| {
                self.geo
                    .as_ref()
                    .is_some_and(|geo| geo.asns.matches(asn, metadata, source))
            }),
            find_process: process_pending
                .then_some(&mut resolve_process as &mut dyn FnMut(&mut Metadata)),
            sub_rules: Some(&self.sub_rules),
        };
        let (matched, adapter) = rule.matches(metadata, &mut helper);
        let lookup = deferred.into_inner().map(|(lookup, before_lookup)| {
            // A logical rule may keep evaluating with incomplete metadata. Run
            // it again after the first lookup from the state it requested.
            *metadata = before_lookup;
            lookup
        });
        (matched, adapter, lookup)
    }

    pub(crate) fn hosts_dial_target(&self, metadata: &mut Metadata) -> Option<Metadata> {
        if !metadata.host.is_empty()
            && let Some(destination) = self.resolver.host_override(&metadata.host)
            && let Some(ip) = destination.ip()
            && !self.resolver.is_fakeip(ip)
        {
            metadata.dns_mode = DnsMode::Hosts;
            set_hosts_destination(metadata, destination);
            mahoro_common::conn_trace::record_with(|| TraceStage::Hosts {
                outcome: "override",
                host: Some(metadata.host.clone()),
                dst_ip: Some(ip.to_canonical().to_string()),
            });
            return Some(metadata.pure());
        }
        None
    }
}
