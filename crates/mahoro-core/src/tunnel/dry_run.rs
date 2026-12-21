use super::{DnsMode, IpAddr, Metadata, ProxyType, RuleProbe, Tunnel, TunnelMode, io};

/// 规则序号从 1 开始，未命中或跳过规则时为 0。出口链按策略组到最终节点排列。
#[derive(Debug, PartialEq, Eq, serde::Serialize)]
pub struct DryRunMatch {
    pub mode: TunnelMode,
    pub rule_index: usize,
    pub rule_total: usize,
    pub rule_type: String,
    #[serde(skip_serializing)]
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
    pub async fn dry_run_match(&self, metadata: Metadata) -> io::Result<DryRunMatch> {
        self.probe_route(metadata, &mut RuleProbe::new(self.mode()))
            .await
    }

    pub(super) async fn probe_route(
        &self,
        metadata: Metadata,
        probe: &mut RuleProbe,
    ) -> io::Result<DryRunMatch> {
        mahoro_outbound::group::preview(self.predict_route(metadata, probe)).await
    }

    async fn predict_route(
        &self,
        mut metadata: Metadata,
        probe: &mut RuleProbe,
    ) -> io::Result<DryRunMatch> {
        Self::apply_dns_mapping(&self.resolver, &mut metadata);
        if metadata.host.is_empty()
            && metadata
                .dst_ip
                .is_some_and(|ip| self.resolver.is_fakeip(ip))
        {
            probe.unknown = Some("missing-fakeip");
            mahoro_common::notes::mark("unknown", "missing-fakeip");
            return Err(io::Error::other("fake DNS record missing"));
        }
        let matched = self.route_inbound(&mut metadata, Some(probe)).await?;
        if probe.unknown.is_some() {
            return Err(io::Error::other("lookup required"));
        }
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
            mahoro_common::notes::proxy("member", next.name());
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
