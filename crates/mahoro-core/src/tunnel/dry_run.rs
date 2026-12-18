use super::{DnsMode, IpAddr, Metadata, ProxyType, RuleProbe, Tunnel, TunnelMode, io};

/// 规则序号从 1 开始，未命中或跳过规则时为 0。出口链按策略组到最终节点排列。
#[derive(Debug, PartialEq, Eq)]
pub struct DryRunMatch {
    pub mode: TunnelMode,
    pub rule_index: usize,
    pub rule_total: usize,
    pub rule_type: String,
    pub rule_payload: String,
    pub adapter: String,
    pub chain: Vec<String>,
    pub resolved_ip: Option<IpAddr>,
    pub dns_mode: DnsMode,
    pub blocked: bool,
    pub direct: bool,
}

impl Tunnel {
    /// 复用实时规则、Hosts 和 FakeIP 映射。规则可能要求 DNS 或进程查询；
    /// 不建立业务连接，不登记 tracker，也不改变规则统计或轮询组的选择位置。
    pub async fn dry_run_match(&self, mut metadata: Metadata) -> io::Result<DryRunMatch> {
        Self::apply_dns_mapping(&self.resolver, &mut metadata);
        if metadata.host.is_empty()
            && metadata
                .dst_ip
                .is_some_and(|ip| self.resolver.is_fakeip(ip))
        {
            return Err(io::Error::other("fake DNS record missing"));
        }
        let mut probe = RuleProbe {
            mode: self.mode(),
            index: 0,
            total: None,
        };
        let matched = self.route_inbound(&mut metadata, Some(&mut probe)).await?;
        let total = probe.total.unwrap_or_else(|| {
            self.sub_rules.get(&metadata.special_rules).map_or_else(
                || self.rules.read().map_or(0, |table| table.rules().len()),
                Vec::len,
            )
        });
        let mut leaf = matched.adapter;
        let mut chain = vec![leaf.name().to_owned()];
        while let Some(next) = leaf.unwrap_member(&metadata) {
            if chain.iter().any(|seen| seen == next.name()) {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "cyclic outbound group",
                ));
            }
            chain.push(next.name().to_owned());
            leaf = next;
        }
        Ok(DryRunMatch {
            mode: probe.mode,
            rule_index: probe.index,
            rule_total: total,
            rule_type: matched.rule_name,
            rule_payload: matched.rule_payload,
            adapter: chain[0].clone(),
            chain,
            resolved_ip: metadata.dst_ip,
            dns_mode: metadata.dns_mode,
            blocked: matches!(leaf.proxy_type(), ProxyType::Reject | ProxyType::RejectDrop),
            direct: leaf.proxy_type() == ProxyType::Direct,
        })
    }
}
