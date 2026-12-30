//! Resolution entry points, hosts/FakeIP overlays, policy/fallback selection, and wire exchange.

use std::borrow::Cow;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::ops::ControlFlow::{self, Break, Continue};
use std::sync::Arc;

use hickory_proto::op::{Message, ResponseCode};
use hickory_proto::rr::rdata::svcb::SvcParamValue;
use hickory_proto::rr::{DNSClass, Name, RData, Record, RecordType, rdata::CNAME};
use hickory_proto::serialize::binary::BinEncodable;
use mahoro_common::constant::DnsMode;
use rand::seq::IteratorRandom;

use super::DnsResolver;
#[cfg(feature = "embed")]
use super::observation::{self, QueryTrace};
use super::types::{
    DEFAULT_DNS_TIMEOUT, DnsError, Exchange, HOSTS_TTL, IpFamily, MAX_ALIAS_DEPTH,
    MAX_CACHE_TTL_SECS, MIN_CACHE_TTL_SECS, NameServerProtocol, QueryInitiator, ResolveResult,
    ServiceQuery, ServiceTarget, UdpFastAnswer, add_ip_answer, build_ip_response,
    build_query_message, current_query_initiator, dns_hosts, extract_ips_and_ttl, lowercase,
    query_domain, sanitized_answer_source, sanitized_dns_error, trace_qtype_label,
    upstream_mappable, with_query_initiator,
};
use super::upstream::{
    Comparison, UpstreamRace, Upstreams, resolve_bootstrap_addrs, synthetic_response,
};
use crate::hosts::HostValue;
use crate::policy::ResponseAction;

impl DnsResolver {
    /// Chooses one bootstrap address, preferring IPv4 when both families are available.
    pub async fn bootstrap_addr(&self, host: &str, port: u16) -> Result<SocketAddr, DnsError> {
        let addrs = self.bootstrap_addrs(host, port).await?;
        let is_ipv4 = |addr: &SocketAddr| addr.ip().to_canonical().is_ipv4();
        let has_ipv4 = addrs.iter().any(is_ipv4);
        addrs
            .into_iter()
            .filter(|addr| !has_ipv4 || is_ipv4(addr))
            .choose(&mut rand::rng())
            .ok_or_else(|| DnsError::NoAddresses(format!("no bootstrap addresses for {host}")))
    }

    /// Returns all bootstrap addresses for a DNS server.
    pub async fn bootstrap_addrs(
        &self,
        host: &str,
        port: u16,
    ) -> Result<Vec<SocketAddr>, DnsError> {
        resolve_bootstrap_addrs(host, port, &self.upstream_options()).await
    }

    /// Resolves `host` to one or more IP addresses (`A`, and `AAAA` when `ipv6` is enabled).
    pub async fn resolve_ip(&self, host: &str) -> Result<ResolveResult, DnsError> {
        self.resolve_ip_inner(host, 0, true, None).await
    }

    /// Resolves the destination for IP rules, bypassing synthetic FakeIP allocation.
    pub async fn resolve_real_ip(&self, host: &str) -> Result<ResolveResult, DnsError> {
        self.resolve_ip_inner(host, 0, false, None).await
    }

    /// 使用代理服务器专用解析器，未配置时沿用主解析器并保留查询来源。
    pub async fn resolve_proxy_host(
        &self,
        host: &str,
        family: Option<IpFamily>,
    ) -> Result<ResolveResult, DnsError> {
        with_query_initiator(
            QueryInitiator::Proxy,
            self.proxy_server().resolve_ip_inner(host, 0, false, family),
        )
        .await
    }

    /// Resolves a single address family with the same host aliases and cache as normal dialing.
    pub async fn resolve_real_ip_family(
        &self,
        host: &str,
        family: IpFamily,
    ) -> Result<ResolveResult, DnsError> {
        self.resolve_ip_inner(host, 0, false, Some(family)).await
    }

    async fn resolve_ip_inner(
        &self,
        host: &str,
        depth: usize,
        allow_fakeip: bool,
        family: Option<IpFamily>,
    ) -> Result<ResolveResult, DnsError> {
        mahoro_common::notes::mark("dns", if depth == 0 { "lookup" } else { "alias" });
        if depth > MAX_ALIAS_DEPTH {
            return Err(DnsError::ResolveFailed(format!(
                "hosts alias loop detected for {host}"
            )));
        }
        if family == Some(IpFamily::V6) && !self.ipv6_enabled() {
            return Err(DnsError::Ipv6Disabled);
        }

        let trimmed = host.trim().trim_end_matches('.');
        if let Ok(ip) = trimmed.parse::<IpAddr>() {
            if family.is_some_and(|family| !family.matches(ip)) {
                return Err(DnsError::IpVersionMismatch);
            }
            return Ok(ResolveResult {
                ips: vec![ip],
                ttl: MAX_CACHE_TTL_SECS,
                from_fakeip: false,
                from_cache: false,
                scopes: Vec::new(),
            });
        }

        let lowered = trimmed.to_ascii_lowercase();

        // 1. Custom & system hosts lookup.
        if let Some(entries) = self.config.hosts.lookup(&lowered) {
            let mut ips = Vec::new();
            let mut scopes = Vec::new();
            let mut alias = None;
            for entry in entries {
                if let Some(ip) = entry
                    .ip()
                    .filter(|ip| family.is_none_or(|family| family.matches(*ip)))
                {
                    if let HostValue::ScopedIpv6(scope) = entry {
                        scopes.push((ips.len(), scope));
                    }
                    ips.push(ip.to_canonical());
                } else if let HostValue::Domain(target) = entry
                    && alias.is_none()
                {
                    alias = Some(target);
                }
            }
            if !ips.is_empty() {
                mahoro_common::conn_trace::record_with(|| {
                    mahoro_common::conn_trace::TraceStage::Hosts {
                        outcome: "override",
                        host: Some(lowered.clone()),
                        dst_ip: ips.first().map(ToString::to_string),
                    }
                });
                return Ok(ResolveResult {
                    ips,
                    ttl: 60,
                    from_fakeip: false,
                    from_cache: false,
                    scopes,
                });
            }
            if let Some(next_host) = alias {
                return Box::pin(self.resolve_ip_inner(
                    &next_host,
                    depth + 1,
                    allow_fakeip,
                    family,
                ))
                .await;
            }
        }

        // 2. FakeIP mode short-circuit.
        if allow_fakeip
            && self.config.mode == DnsMode::FakeIp
            && !self.config.fakeip_filter.should_skip(&lowered)
        {
            let mut ips = Vec::new();
            if let Some(pool4) = &self.config.fakeip_v4 {
                ips.push(Self::fakeip_address(pool4, &lowered).await?);
            }
            if self.fake_ipv6_enabled()
                && let Some(pool6) = self.fakeip_v6.get()
            {
                ips.push(Self::fakeip_address(pool6, &lowered).await?);
            }
            if !ips.is_empty() {
                return Ok(ResolveResult {
                    ips,
                    ttl: self.config.fakeip_ttl,
                    from_fakeip: true,
                    from_cache: false,
                    scopes: Vec::new(),
                });
            }
        }

        // 3. Real upstream resolution (A, and optionally AAAA).
        if let Some(family) = family {
            return self.query_record(&lowered, family.record_type()).await;
        }
        let a = self.query_record(&lowered, RecordType::A);
        tokio::pin!(a);
        if !self.ipv6_enabled() {
            return a.await;
        }

        // Start both questions in this request's scope. Only the time *after*
        // A completes counts against the grace period, even on an A error.
        let aaaa = self.query_record_inner(&lowered, RecordType::AAAA, true);
        tokio::pin!(aaaa);
        let (a_res, aaaa_res) = tokio::select! {
            v6 = &mut aaaa => (a.await, v6),
            v4 = &mut a => {
                let Ok(v6) = tokio::time::timeout(self.config.ipv6_timeout, aaaa).await else {
                    return v4;
                };
                (v4, v6)
            }
        };
        match (a_res, aaaa_res) {
            (Ok(mut v4), Ok(v6)) => {
                v4.ips.extend(v6.ips);
                v4.ttl = v4.ttl.min(v6.ttl);
                Ok(v4)
            }
            (Ok(v4), Err(_)) => Ok(v4),
            (Err(_), Ok(v6)) => Ok(v6),
            (Err(e), Err(_)) => Err(e),
        }
    }

    /// Queries a single DNS record type (`A` or `AAAA`) with TTL cache and policy routing.
    pub async fn query_record(
        &self,
        domain: &str,
        record_type: RecordType,
    ) -> Result<ResolveResult, DnsError> {
        self.query_record_inner(domain, record_type, false).await
    }

    async fn query_record_inner(
        &self,
        domain: &str,
        record_type: RecordType,
        speculative: bool,
    ) -> Result<ResolveResult, DnsError> {
        let query = build_query_message(&lowercase(domain), record_type)?;
        let (response, from_cache) = self.exchange_cached(&query, speculative).await?;
        let (ips, ttl) = extract_ips_and_ttl(&response, record_type);
        if ips.is_empty() {
            return Err(DnsError::NoAddresses(format!(
                "no {record_type} records for {domain}"
            )));
        }

        let clamped_ttl = ttl.clamp(MIN_CACHE_TTL_SECS, MAX_CACHE_TTL_SECS);
        Ok(ResolveResult {
            ips,
            ttl: clamped_ttl,
            from_fakeip: false,
            from_cache,
            scopes: Vec::new(),
        })
    }

    /// Fetches the ECH parameter of an HTTPS record without applying address overlays.
    pub async fn resolve_ech(&self, name: &str) -> Result<Vec<u8>, DnsError> {
        let query = build_query_message(&name.to_ascii_lowercase(), RecordType::HTTPS)?;
        let (response, _) = self.exchange_cached(&query, false).await?;
        response
            .answers
            .into_iter()
            .find_map(|record| {
                let RData::HTTPS(https) = record.data else {
                    return None;
                };
                https
                    .0
                    .svc_params
                    .into_iter()
                    .find_map(|(_, value)| match value {
                        SvcParamValue::EchConfigList(config) => Some(config.0),
                        _ => None,
                    })
            })
            .ok_or_else(|| {
                DnsError::ResolveFailed(format!("no ECH config found in DNS records for {name}"))
            })
    }

    pub(crate) fn start_service(
        &self,
        req: &Message,
    ) -> ControlFlow<Result<Message, DnsError>, ServiceQuery> {
        let state = Exchange {
            cached: false,
            speculative: false,
            trace_enabled: false,
            trace_upstream: None,
            #[cfg(feature = "embed")]
            trace: QueryTrace::begin(&self.bootstrap.observer, || QueryInitiator::App),
        };
        let result = match self.exchange_hosts_sync(req) {
            Ok(Continue(target)) => return Continue(ServiceQuery { state, target }),
            Ok(Break(response)) => Ok(response),
            Err(error) => Err(error),
        };
        #[cfg(feature = "embed")]
        if let Some(trace) = state.trace {
            trace.finish(req, result.as_ref(), false);
        }
        Break(result)
    }

    /// Decide simple UDP queries once. A miss goes straight to the service
    /// stage; aliases and oversized answers still need the full message.
    pub(crate) fn emit_udp_hosts(
        &self,
        domain: &str,
        qtype: RecordType,
        capacity: usize,
        mut emit: impl FnMut(IpAddr),
    ) -> Option<ControlFlow<()>> {
        #[cfg(feature = "embed")]
        if self.bootstrap.observer.snapshot().is_some() {
            return None;
        }
        if self.config.use_hosts {
            let mut answer = |hosts: &[HostValue]| {
                if hosts.len() > capacity || hosts.iter().any(|v| matches!(v, HostValue::Domain(_)))
                {
                    return None;
                }
                if let Some(ips) = self.host_addresses(domain, hosts, qtype) {
                    ips.for_each(&mut emit);
                }
                Some(Break(()))
            };
            if let Some(result) = self.config.hosts.with_configured(domain, &mut answer) {
                return result;
            }
            if let Some(hosts) = self.config.hosts.lookup_system(domain) {
                return answer(&hosts);
            }
        }
        Some(Continue(()))
    }

    /// Only after the UDP Hosts/observer check. Handles inline FakeIP leases
    /// and fresh upstream cache hits (including `nameserver-policy` and
    /// `fallback` resolvers when no synthetic `rcode://` server applies).
    pub(crate) fn udp_after_hosts(
        &self,
        domain: &str,
        qtype: RecordType,
        capacity: usize,
    ) -> ControlFlow<UdpFastAnswer, ServiceQuery> {
        if self.response_rules.is_empty() {
            if self.config.mode == DnsMode::FakeIp && !self.config.fakeip_filter.should_skip(domain)
            {
                match qtype {
                    RecordType::A => {
                        if let Some(pool) = &self.config.fakeip_v4
                            && !pool.is_persistent()
                            && capacity >= 1
                            && let Ok(ip) = pool.lookup(domain)
                        {
                            return Break(UdpFastAnswer::FakeIp {
                                ip: Some(ip),
                                ttl: self.config.fakeip_ttl,
                            });
                        }
                    }
                    RecordType::AAAA => {
                        if self.fake_ipv6_enabled() {
                            if let Some(pool) = self.fakeip_v6.get()
                                && !pool.is_persistent()
                                && capacity >= 1
                                && let Ok(ip) = pool.lookup(domain)
                            {
                                return Break(UdpFastAnswer::FakeIp {
                                    ip: Some(ip),
                                    ttl: self.config.fakeip_ttl,
                                });
                            }
                        } else if self.config.fakeip_v4.is_some() {
                            return Break(UdpFastAnswer::FakeIp { ip: None, ttl: 0 });
                        }
                    }
                    _ => {}
                }
                return Continue(ServiceQuery {
                    state: Exchange::default(),
                    target: ServiceTarget::Original,
                });
            }

            if qtype != RecordType::AAAA || self.client_ipv6_enabled() {
                let primary = self.primary();
                let rcode_bypass = if !self.has_any_rcode_server(primary.has_rcode) {
                    false
                } else {
                    let policy = self.config.policy.servers_for_domain(domain);
                    let fallback = &self.config.fallback;
                    let may_fallback = policy.is_none() && !fallback.nameservers.is_empty();
                    let fallback_only = may_fallback && fallback.matches_domain(domain);
                    let compare_fallback = may_fallback && !fallback_only;
                    if compare_fallback {
                        false
                    } else {
                        let servers = if let Some(policy) = policy {
                            policy
                        } else if fallback_only {
                            fallback.nameservers.as_slice()
                        } else {
                            primary.servers.as_ref()
                        };
                        servers.iter().any(|s| {
                            matches!(s.protocol, NameServerProtocol::Rcode(_))
                                && s.disabled_types.is_empty()
                                && s.ecs.is_none()
                        })
                    }
                };
                if !rcode_bypass
                    && let Some((answer, elapsed)) =
                        primary.cache.try_udp_hit_ascii(domain, qtype, capacity)
                {
                    let disable_mapping =
                        self.config.mode == DnsMode::FakeIp && self.config.fakeip_disable_mapping;
                    if !disable_mapping {
                        self.remember_upstream(domain, answer.records.iter().map(|&(ip, _)| ip));
                    }
                    return Break(UdpFastAnswer::Cached { answer, elapsed });
                }
            }
        }
        Continue(ServiceQuery {
            state: Exchange::default(),
            target: ServiceTarget::Original,
        })
    }

    fn host_addresses<'a>(
        &self,
        domain: &str,
        hosts: &'a [HostValue],
        qtype: RecordType,
    ) -> Option<impl Iterator<Item = IpAddr> + use<'a>> {
        let mut ips = hosts
            .iter()
            .filter_map(HostValue::ip)
            .filter(move |ip| {
                matches!(
                    (qtype, ip),
                    (RecordType::A, IpAddr::V4(_)) | (RecordType::AAAA, IpAddr::V6(_))
                )
            })
            .peekable();
        ips.peek()?;
        self.remember_host(domain, ips.clone());
        Some(ips)
    }

    fn exchange_hosts_sync(
        &self,
        req: &Message,
    ) -> Result<ControlFlow<Message, ServiceTarget>, DnsError> {
        let Some(question) = req.queries.first() else {
            return Err(DnsError::Proto("empty DNS query".to_string()));
        };
        let qtype = question.query_type();
        if self.config.use_hosts
            && !self.config.hosts.is_empty_fast()
            && question.query_class() == DNSClass::IN
            && matches!(qtype, RecordType::A | RecordType::AAAA | RecordType::CNAME)
        {
            let mut domain_buf = [0u8; 256];
            let domain = query_domain(question.name(), &mut domain_buf);
            // Zero-clone fast path for direct non-alias configured hosts entries.
            if let Some(Some(outcome)) = self.config.hosts.with_configured(&domain, |hosts| {
                if qtype != RecordType::CNAME && matches!(hosts, [HostValue::Domain(_)]) {
                    return None;
                }
                if let Some(ips) = self.host_addresses(&domain, hosts, qtype) {
                    let mut response = build_ip_response(req, question);
                    for ip in ips {
                        add_ip_answer(&mut response, question, ip, HOSTS_TTL);
                    }
                    return Some(Break(response));
                }
                if let Some(target) = hosts.iter().find_map(|host| match host {
                    HostValue::Domain(target) => Some(target.clone()),
                    _ => None,
                }) {
                    return Some(Continue(ServiceTarget::Alias(target)));
                }
                if matches!(qtype, RecordType::A | RecordType::AAAA) {
                    return Some(Break(build_ip_response(req, question)));
                }
                Some(Continue(ServiceTarget::Original))
            }) {
                return Ok(outcome);
            }
            if let Some(hosts) = dns_hosts(&self.config.hosts, &domain, qtype)? {
                if let Some(ips) = self.host_addresses(&domain, &hosts, qtype) {
                    let mut response = build_ip_response(req, question);
                    for ip in ips {
                        add_ip_answer(&mut response, question, ip, HOSTS_TTL);
                    }
                    return Ok(Break(response));
                }
                if let Some(target) = hosts.into_iter().find_map(|host| match host {
                    HostValue::Domain(target) => Some(target),
                    _ => None,
                }) {
                    return Ok(Continue(ServiceTarget::Alias(target)));
                }
                if matches!(qtype, RecordType::A | RecordType::AAAA) {
                    return Ok(Break(build_ip_response(req, question)));
                }
            }
        }
        Ok(Continue(ServiceTarget::Original))
    }

    /// Serves a DNS query with the configured Hosts and FakeIP overlays.
    pub async fn exchange(&self, req: &Message) -> Result<Message, DnsError> {
        self.exchange_service(req, false).await
    }

    pub(crate) async fn exchange_service(
        &self,
        req: &Message,
        relay: bool,
    ) -> Result<Message, DnsError> {
        let deadline = relay.then(|| tokio::time::Instant::now() + DEFAULT_DNS_TIMEOUT);
        match self.start_service(req) {
            Break(result) => result,
            Continue(query) => self.finish_service(req, query, deadline).await,
        }
    }

    pub(crate) async fn finish_service(
        &self,
        req: &Message,
        query: ServiceQuery,
        deadline: Option<tokio::time::Instant>,
    ) -> Result<Message, DnsError> {
        let ServiceQuery { mut state, target } = query;
        let exchange = self.exchange_inner(req, target, &mut state);
        let result = if let Some(deadline) = deadline {
            tokio::time::timeout_at(deadline, exchange)
                .await
                .unwrap_or_else(|_| Err(DnsError::Io(io::ErrorKind::TimedOut.into())))
        } else {
            exchange.await
        };
        #[cfg(feature = "embed")]
        if let Some(trace) = state.trace {
            trace.finish(req, result.as_ref(), state.cached);
        }
        result
    }

    async fn exchange_inner(
        &self,
        req: &Message,
        target: ServiceTarget,
        state: &mut Exchange,
    ) -> Result<Message, DnsError> {
        let question = &req.queries[0];
        let name = match target {
            ServiceTarget::Original => {
                let mut domain_buf = [0u8; 256];
                let domain = query_domain(question.name(), &mut domain_buf);
                return self.exchange_without_hosts(req, &domain, state).await;
            }
            ServiceTarget::Alias(target) => {
                let target = target.trim_end_matches('.');
                if !target.contains('\\') {
                    // Configured host aliases preserve their DNS label bytes.
                    Name::from_labels(target.split('.').map(str::as_bytes))
                } else if target.is_ascii() {
                    Name::from_ascii(format!("{target}."))
                } else {
                    Name::from_utf8(format!("{target}."))
                }
                .map_err(|error| DnsError::InvalidDomain(error.to_string()))?
            }
        };
        let mut response = if question.query_type() == RecordType::CNAME {
            build_ip_response(req, question)
        } else {
            let mut aliased = req.clone();
            aliased.queries[0].set_name(name.clone());
            self.exchange_without_hosts(&aliased, &name.to_utf8(), state)
                .await?
        };
        response.queries.clone_from(&req.queries);
        response.answers.insert(
            0,
            Record::from_rdata(
                question.name().clone(),
                HOSTS_TTL,
                RData::CNAME(CNAME(name)),
            ),
        );
        Ok(response)
    }

    async fn exchange_without_hosts(
        &self,
        req: &Message,
        name: &str,
        state: &mut Exchange,
    ) -> Result<Message, DnsError> {
        let question = &req.queries[0];
        let domain = name.trim_end_matches('.');
        let qtype = question.query_type();
        // Both the UDP fast-path miss and decoded requests (including Hosts
        // alias targets) reach this point. A forwarded query never re-enters it.
        let normalized = if self.response_rules.is_empty() && self.config.mode != DnsMode::FakeIp {
            Cow::Borrowed(domain)
        } else {
            lowercase(domain)
        };
        let action = if question.query_class() == DNSClass::IN {
            self.response_rules
                .iter()
                .find(|rule| rule.matches(&normalized, qtype))
                .map(|rule| rule.action)
        } else {
            None
        };
        let fake = match action {
            Some(ResponseAction::NoData) => return Ok(build_ip_response(req, question)),
            Some(ResponseAction::Refused) => {
                let mut response = build_ip_response(req, question);
                response.metadata.response_code = ResponseCode::Refused;
                return Ok(response);
            }
            Some(ResponseAction::Fixed(ip, ttl)) => {
                let mut response = build_ip_response(req, question);
                add_ip_answer(&mut response, question, ip, ttl);
                return Ok(response);
            }
            Some(ResponseAction::Forward) => false,
            Some(ResponseAction::FakeIp) => true,
            None => {
                self.config.mode == DnsMode::FakeIp
                    && !self.config.fakeip_filter.should_skip(&normalized)
            }
        };
        if fake {
            let pool = match qtype {
                RecordType::A => self.config.fakeip_v4.as_ref(),
                RecordType::AAAA if self.fake_ipv6_enabled() => self.fakeip_v6.get(),
                RecordType::AAAA | RecordType::HTTPS | RecordType::SVCB => {
                    return Ok(build_ip_response(req, question));
                }
                _ => return self.exchange_for_service(req, domain, state).await,
            };
            let ip = match pool {
                Some(pool) => Some(Self::fakeip_address(pool, &normalized).await?),
                None => None,
            };
            let mut response = build_ip_response(req, question);
            if let Some(ip) = ip {
                add_ip_answer(&mut response, question, ip, self.config.fakeip_ttl);
            }
            return Ok(response);
        }
        if qtype == RecordType::AAAA && !self.client_ipv6_enabled() {
            return Ok(build_ip_response(req, question));
        }
        self.exchange_for_service(req, domain, state).await
    }

    async fn exchange_for_service(
        &self,
        req: &Message,
        domain: &str,
        state: &mut Exchange,
    ) -> Result<Message, DnsError> {
        let mut response = self.exchange_cached_inner(req, domain, state).await?;
        let disable_mapping =
            self.config.mode == DnsMode::FakeIp && self.config.fakeip_disable_mapping;
        if !disable_mapping
            && let Some(q) = req.queries.first()
            && q.query_class() == DNSClass::IN
            && matches!(
                q.query_type(),
                RecordType::A | RecordType::AAAA | RecordType::CNAME
            )
        {
            self.remember_upstream(
                domain,
                response.answers.iter().filter_map(|r| r.data.ip_addr()),
            );
        }
        response.metadata.recursion_desired = req.metadata.recursion_desired;
        response.metadata.authoritative = true;
        Ok(response)
    }

    fn remember_upstream(&self, domain: &str, ips: impl Iterator<Item = IpAddr>) {
        self.remember_host(domain, ips.filter(|addr| upstream_mappable(*addr)));
    }

    /// Forwards a DNS control-plane query to the configured resolver, bypassing FakeIP.
    pub async fn exchange_upstream(&self, req: &Message) -> Result<Message, DnsError> {
        self.exchange_cached(req, false)
            .await
            .map(|(response, _)| response)
    }

    async fn exchange_cached(
        &self,
        req: &Message,
        speculative: bool,
    ) -> Result<(Message, bool), DnsError> {
        let mut state = Exchange {
            speculative,
            ..Default::default()
        };
        let conn_trace_start = if mahoro_common::conn_trace::is_active() {
            state.trace_enabled = true;
            Some(std::time::Instant::now())
        } else {
            None
        };
        #[cfg(feature = "embed")]
        {
            state.trace = QueryTrace::begin(&self.bootstrap.observer, || {
                observation::INITIATOR
                    .try_with(|value| *value)
                    .unwrap_or(self.initiator)
            });
        }
        let question = req
            .queries
            .first()
            .ok_or_else(|| DnsError::Proto("empty DNS query".to_owned()))?;
        let name = question.name().to_utf8();
        let result = self
            .exchange_cached_inner(req, name.trim_end_matches('.'), &mut state)
            .await;
        if let Some(start) = conn_trace_start {
            let initiator = current_query_initiator(self.initiator).as_str();
            let qtype = trace_qtype_label(question.query_type());
            let duration_us = start.elapsed().as_micros() as u64;
            let host = name.trim_end_matches('.').to_owned();
            let (result_count, ips, error) = match &result {
                Ok(message) => {
                    let mut ips = Vec::new();
                    let mut count = 0usize;
                    for record in &message.answers {
                        let ip = match record.data {
                            RData::A(v4) => Some(IpAddr::V4(v4.0)),
                            RData::AAAA(v6) => Some(IpAddr::V6(v6.0)),
                            _ => None,
                        };
                        if let Some(ip) = ip {
                            count += 1;
                            if ips.len() < mahoro_common::conn_trace::MAX_DNS_TRACE_IPS {
                                ips.push(ip.to_canonical().to_string());
                            }
                        }
                    }
                    (count, ips, None)
                }
                Err(err) => (0, Vec::new(), Some(sanitized_dns_error(err).to_owned())),
            };
            let upstream = state.trace_upstream.take();
            let cached = state.cached;
            mahoro_common::conn_trace::record_with(|| {
                mahoro_common::conn_trace::TraceStage::DnsLookup {
                    initiator,
                    host,
                    qtype,
                    cached,
                    upstream,
                    result_count,
                    ips,
                    duration_us,
                    error,
                }
            });
        }
        #[cfg(feature = "embed")]
        if let Some(trace) = state.trace {
            trace.finish(req, result.as_ref(), state.cached);
        }
        result.map(|message| (message, state.cached))
    }

    async fn exchange_cached_inner(
        &self,
        req: &Message,
        domain: &str,
        state: &mut Exchange,
    ) -> Result<Message, DnsError> {
        let question = &req.queries[0];
        let upstream = self.primary();
        let can_fast_cache = req.signature.is_none()
            && !self.has_any_rcode_server(upstream.has_rcode)
            && !state.trace_enabled
            && {
                #[cfg(feature = "embed")]
                {
                    state.trace.is_none()
                }
                #[cfg(not(feature = "embed"))]
                {
                    true
                }
            };
        if can_fast_cache && let Some((response, _source)) = upstream.cache.try_exchange_hit(req) {
            state.cached = true;
            return Ok(response);
        }
        let policy = self.config.policy.servers_for(question.name(), domain);
        let fallback = &self.config.fallback;
        let may_fallback = policy.is_none()
            && !fallback.nameservers.is_empty()
            && question.query_class() == DNSClass::IN
            && matches!(
                question.query_type(),
                RecordType::A | RecordType::AAAA | RecordType::CNAME
            );
        let fallback_only = may_fallback && fallback.matches_domain(domain);
        let servers = if let Some(policy) = policy {
            policy
        } else if fallback_only {
            fallback.nameservers.as_slice()
        } else {
            upstream.servers.as_ref()
        };
        let compare_fallback = may_fallback && !fallback_only;
        if !compare_fallback && let Some(answer) = synthetic_response(servers, req) {
            if state.trace_enabled {
                state.trace_upstream = sanitized_answer_source(answer.source, servers, &[]);
            }
            #[cfg(feature = "embed")]
            if let Some(trace) = &mut state.trace {
                trace.answered(answer.source, servers, &[]);
            }
            return Ok(answer.message);
        }
        let prepare = || {
            let list = if let Some(policy) = policy {
                Upstreams::Configured(policy.into())
            } else if fallback_only {
                Upstreams::Fallback(fallback.clone())
            } else {
                Upstreams::Configured(upstream.servers.clone())
            };
            let race = Arc::new(UpstreamRace {
                servers: list,
                wire: req.to_bytes().map_err(|error| error.to_string()),
                options: self.upstream_options(),
            });
            let comparison = compare_fallback.then(|| {
                Arc::new(Comparison {
                    filter: fallback.clone(),
                    primary: synthetic_response(servers, req).map(Box::new),
                    secondary: synthetic_response(&fallback.nameservers, req).map(Box::new),
                })
            });
            move || race.clone().run(comparison.clone())
        };
        let result = if req.signature.is_some() {
            prepare()().await.map(|answer| (answer, false))
        } else {
            upstream
                .cache
                .exchange_answer(question, state.speculative, prepare)
                .await
        };
        if !matches!(&result, Ok((_, true)))
            && let Some(observer) = self
                .upstream_status
                .get()
                .and_then(std::sync::Weak::upgrade)
        {
            observer.completed(result.is_ok());
        }
        let (answer, cached) = result?;
        state.cached = cached;
        if state.trace_enabled {
            state.trace_upstream =
                sanitized_answer_source(answer.source, servers, &fallback.nameservers);
        }
        #[cfg(feature = "embed")]
        if let Some(trace) = &mut state.trace {
            trace.answered(answer.source, servers, &fallback.nameservers);
        }
        let mut response = answer.message;
        response.metadata.id = req.metadata.id;
        response.queries.clone_from(&req.queries);
        Ok(response)
    }
}
