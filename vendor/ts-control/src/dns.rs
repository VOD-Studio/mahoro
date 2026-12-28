//! 将控制端下发的 DNS 快照转换为 Mahoro 本地解析和转发需要的数据。

use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, SocketAddr};

use ts_control_serde::{DnsRecord, DnsResolver as WireResolver, DnsResolverAddr};

/// 控制端为 MagicDNS 指定的地址记录。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExtraRecord {
    /// 小写、无末尾点的域名。
    pub name: String,
    /// A 或 AAAA 记录的值。
    pub addr: IpAddr,
}

/// 普通 DNS 的服务器地址；HTTP(S) 端点单独保留原始 URL。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ResolverTransport {
    /// 传统 DNS，可在截断时对同一地址使用 TCP。
    Udp(SocketAddr),
}

/// 可直接通过 IP 地址访问的 DNS 上游。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct DnsResolver {
    /// 传输方式和地址。
    pub transport: ResolverTransport,
    /// 使用出口节点时仍保留这个上游。
    pub use_with_exit_node: bool,
}

impl DnsResolver {
    pub(crate) fn plaintext(resolver: &WireResolver) -> Option<Self> {
        let DnsResolverAddr::Plaintext(addr) = resolver.addr else {
            return None;
        };
        Some(Self {
            transport: ResolverTransport::Udp(addr),
            use_with_exit_node: resolver.use_with_exit_node,
        })
    }

    /// 普通 DNS 查询的目标地址。
    pub fn udp_addr(&self) -> SocketAddr {
        let ResolverTransport::Udp(addr) = self.transport;
        addr
    }
}

/// 一次完整的 DNS 更新。空快照清除旧配置，缺席的更新则不改变配置。
#[derive(Clone, Default, PartialEq, Eq)]
pub struct DnsConfig {
    /// 是否对尾网域和反向解析域提供权威回答。
    pub magic_dns: bool,
    /// 控制端下发的额外地址记录。
    pub extra_records: Vec<ExtraRecord>,
    /// 全局普通 DNS 上游。
    pub resolvers: Vec<DnsResolver>,
    /// 全局 HTTP(S) 上游。
    pub doh_resolvers: Vec<String>,
    /// 使用出口节点时仍生效的全局 HTTP(S) 上游。
    pub doh_exit_node_resolvers: Vec<String>,
    /// 普通 DNS 备用上游。
    pub fallback_resolvers: Vec<DnsResolver>,
    /// HTTP(S) 备用上游。
    pub doh_fallback_resolvers: Vec<String>,
    /// 所有分流后缀及其普通 DNS 上游，包括只有加密上游的后缀。
    pub routes: BTreeMap<String, Vec<DnsResolver>>,
    /// 按后缀选用的 HTTP(S) 上游。
    pub doh_routes: BTreeMap<String, Vec<String>>,
    /// 使用出口节点时仍生效的分流 HTTP(S) 上游。
    pub doh_exit_node_routes: BTreeMap<String, Vec<String>>,
    /// 控制端明确指定由本地回答的后缀，不含仅因传输方式不支持而没有上游的后缀。
    pub local_domains: BTreeSet<String>,
}

impl std::fmt::Debug for DnsConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DnsConfig")
            .field("magic_dns", &self.magic_dns)
            .field("records", &self.extra_records.len())
            .field("routes", &self.routes.len())
            .field("resolvers", &self.resolvers.len())
            .field("doh_resolvers", &self.doh_resolvers.len())
            .finish_non_exhaustive()
    }
}

impl DnsConfig {
    /// 启用出口节点后仍由本机查询的全局普通 DNS 上游。
    pub fn resolvers_with_exit_node(&self) -> impl Iterator<Item = &DnsResolver> {
        self.resolvers.iter().filter(|r| r.use_with_exit_node)
    }
}

fn canonical(name: &str) -> String {
    name.trim_end_matches('.').to_ascii_lowercase()
}

#[derive(Default)]
struct Resolvers {
    plain: Vec<DnsResolver>,
    doh: Vec<String>,
    exit_doh: Vec<String>,
}

fn split(list: Vec<Option<WireResolver>>, keep_exit: bool) -> Resolvers {
    let mut result = Resolvers::default();
    for resolver in list.into_iter().flatten() {
        if let Some(plain) = DnsResolver::plaintext(&resolver) {
            result.plain.push(plain);
        } else if let DnsResolverAddr::Https(url) | DnsResolverAddr::HttpWireguard(url) =
            resolver.addr
        {
            if keep_exit && resolver.use_with_exit_node {
                result.exit_doh.push(url.clone());
            }
            result.doh.push(url);
        }
    }
    result
}

impl From<ts_control_serde::DnsConfig<'_>> for DnsConfig {
    fn from(wire: ts_control_serde::DnsConfig<'_>) -> Self {
        let global = split(wire.resolvers, true);
        let fallback = split(wire.fallback_resolvers, false);
        let mut config = Self {
            magic_dns: wire.magic_dns,
            extra_records: wire
                .extra_records
                .into_iter()
                .filter_map(|record| {
                    let (name, addr) = match record {
                        DnsRecord::A { name, value } => (name, IpAddr::V4(value)),
                        DnsRecord::AAAA { name, value } => (name, IpAddr::V6(value)),
                        DnsRecord::Other { .. } => return None,
                    };
                    Some(ExtraRecord {
                        name: canonical(name),
                        addr,
                    })
                })
                .collect(),
            resolvers: global.plain,
            doh_resolvers: global.doh,
            doh_exit_node_resolvers: global.exit_doh,
            fallback_resolvers: fallback.plain,
            doh_fallback_resolvers: fallback.doh,
            ..Self::default()
        };
        for (suffix, list) in wire.routes {
            let suffix = canonical(suffix);
            if suffix.is_empty() {
                continue;
            }
            let list = list.unwrap_or_default();
            if list.is_empty() {
                config.local_domains.insert(suffix.clone());
            }
            let route = split(list, true);
            if !route.doh.is_empty() {
                config.doh_routes.insert(suffix.clone(), route.doh);
            }
            if !route.exit_doh.is_empty() {
                config
                    .doh_exit_node_routes
                    .insert(suffix.clone(), route.exit_doh);
            }
            config.routes.insert(suffix, route.plain);
        }
        config
    }
}
