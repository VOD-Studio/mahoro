//! The prediction API accepts routing inputs only. A missing lookup is an
//! unknown result, never a prediction that the connection will go DIRECT.

use std::net::{IpAddr, SocketAddr};

use mahoro_common::metadata::{InboundType, Metadata, Network};
use mahoro_common::notes;
use serde::{Deserialize, Serialize};

use super::{DryRunMatch, RuleProbe, Tunnel};

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "kebab-case")]
struct Request {
    host: Option<String>,
    ip: Option<IpAddr>,
    port: u16,
    network: Option<String>,
    source: Option<SocketAddr>,
    inbound: Option<String>,
    listener: Option<String>,
    process: Option<String>,
    process_path: Option<String>,
    uid: Option<u32>,
    policy: Option<String>,
    sub_rules: Option<String>,
    #[serde(default)]
    lookup: bool,
    #[serde(default)]
    explain: bool,
}

impl Request {
    fn metadata(self) -> Result<Metadata, &'static str> {
        if self.port == 0 || self.host.is_some() == self.ip.is_some() {
            return Err("supply exactly one of host and ip, and a nonzero port");
        }
        let host = match self.host {
            Some(name)
                if !name.is_empty()
                    && name.len() <= 253
                    && name.trim_end_matches('.').split('.').all(|part| {
                        !part.is_empty()
                            && part.len() <= 63
                            && part
                                .chars()
                                .all(|c| c.is_alphanumeric() || matches!(c, '-' | '_'))
                    })
                    && matches!(url::Host::parse(&name), Ok(url::Host::Domain(_))) =>
            {
                name
            }
            Some(_) => return Err("invalid domain; use ip for IP literals"),
            None => String::new(),
        };
        let network = match Network::parse(self.network.as_deref().unwrap_or("tcp")) {
            Ok(network @ (Network::Tcp | Network::Udp)) => network,
            _ => return Err("network must be tcp or udp"),
        };
        let inbound_type = InboundType::parse(self.inbound.as_deref().unwrap_or("SOCKS5"))
            .map_err(|_| "invalid inbound type")?;
        if self.policy.is_some() && self.sub_rules.is_some()
            || self
                .source
                .is_some_and(|s| s.port() == 0 || s.ip().is_unspecified())
            || [
                self.listener.as_ref(),
                self.process.as_ref(),
                self.process_path.as_ref(),
                self.policy.as_ref(),
                self.sub_rules.as_ref(),
            ]
            .into_iter()
            .flatten()
            .any(|s| s.trim().is_empty() || s.len() > 1024 || s.contains(char::is_control))
        {
            return Err("invalid or contradictory routing metadata");
        }
        Ok(Metadata {
            network,
            inbound_type,
            host,
            dst_ip: self.ip,
            dst_port: self.port,
            src_ip: self.source.map(|s| s.ip()),
            src_port: self.source.map_or(0, |s| s.port()),
            raw_src_addr: self.source,
            in_name: self.listener.unwrap_or_default(),
            process: self.process.unwrap_or_default(),
            process_path: self.process_path.unwrap_or_default(),
            uid: self.uid.unwrap_or_default(),
            special_proxy: self.policy.unwrap_or_default(),
            special_rules: self.sub_rules.unwrap_or_default(),
            ..Metadata::default()
        })
    }
}

#[derive(Serialize)]
pub struct Prediction {
    kind: &'static str,
    lookup: bool,
    unknown: Option<&'static str>,
    decision: Option<DryRunMatch>,
    #[serde(skip_serializing_if = "Option::is_none")]
    explanation: Option<notes::Explanation>,
}

impl Tunnel {
    /// CLI-only: populate an isolated prediction tunnel from disk and inline
    /// providers. Do not start health checks, remote downloads or file watches.
    pub async fn load_preview_providers(&self) -> Result<(), &'static str> {
        for provider in self.proxy_providers.values() {
            provider
                .initialize_local(self)
                .await
                .map_err(|_| "cannot read local proxy provider")?;
            if provider.pending_http() {
                return Err("required proxy provider unavailable locally");
            }
        }
        for provider in self.rule_providers.values() {
            provider
                .prepare_payload()
                .await
                .map_err(|_| "cannot prepare local rule provider")?;
            provider
                .initialize_local()
                .await
                .map_err(|_| "cannot read local rule provider")?;
            if provider.pending_http() {
                return Err("required rule provider unavailable locally");
            }
        }
        Ok(())
    }

    /// Decode the same bounded JSON for the CLI and Controller. Do not include
    /// malformed values or underlying resolver errors in diagnostics.
    pub async fn predict(&self, json: &[u8]) -> Result<Prediction, &'static str> {
        if json.len() > 16 * 1024 {
            return Err("route request exceeds 16 KiB");
        }
        let request: Request = serde_json::from_slice(json).map_err(|_| "invalid route request")?;
        let lookup = request.lookup;
        let explain = request.explain;
        let supplied_process =
            request.process.is_some() || request.process_path.is_some() || request.uid.is_some();
        let metadata = request.metadata()?;
        if !metadata.special_rules.is_empty()
            && !self.sub_rules.contains_key(&metadata.special_rules)
        {
            return Err("unknown sub-rule list");
        }
        if !metadata.special_proxy.is_empty() && self.get_proxy(&metadata.special_proxy).is_none() {
            return Err("unknown forced policy");
        }
        let mut probe = RuleProbe::new(self.mode());
        probe.lookup = lookup;
        probe.supplied_process = supplied_process;
        probe.explain = explain;
        let route = self.probe_route(metadata, &mut probe);
        let (result, explanation) = if explain {
            let (decision, events) = notes::explain(route).await;
            (decision, Some(events))
        } else {
            (route.await, None)
        };
        let decision = match (result, probe.unknown) {
            (_, Some(_)) => None,
            (Ok(value), _) => Some(value),
            (Err(_), _) => return Err("cannot predict this route"),
        };
        Ok(Prediction {
            kind: "prediction",
            lookup,
            unknown: probe.unknown,
            decision,
            explanation,
        })
    }
}
