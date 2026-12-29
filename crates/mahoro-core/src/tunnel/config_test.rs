//! Configuration checks follow the same stages as the pinned parser.
//! The caller buffers progress until it knows which process will report it.

use std::path::Path;
use std::sync::Arc;
use std::time::Instant;

use mahoro_rules::geodata::loader::SiteMatcherKind;

use super::{ProxyRegistry, Tunnel, TunnelContinuity};
use crate::config::{ConfigError, ParseStage, ValidatedConfig, parse_with_home};

/// Stages reached by the configuration parser, including on an early return.
#[derive(Default)]
pub struct TestProgress {
    pub started: Option<Instant>,
    pub geodata: Option<(String, &'static str)>,
    pub warnings: Vec<String>,
}

/// The adapter graph used for a dry run is discarded after validation.
/// Constructing it before compiling rules preserves error and log order.
pub struct ConfigTest {
    config: ValidatedConfig,
    proxies: Box<ProxyRegistry>,
}

impl ConfigTest {
    pub fn parse(
        bytes: &[u8],
        home: &Path,
        progress: &mut TestProgress,
    ) -> Result<Self, ConfigError> {
        Self::parse_observed(bytes, home, progress, &mut |_| {})
    }

    fn parse_observed(
        bytes: &[u8],
        home: &Path,
        progress: &mut TestProgress,
        begin: &mut dyn FnMut(&'static str),
    ) -> Result<Self, ConfigError> {
        *progress = TestProgress::default();
        let mut proxies = None;
        begin("decode");
        let config = parse_with_home(bytes, Some(home), None, &mut |stage| {
            match stage {
                ParseStage::Start => {
                    progress.started = Some(Instant::now());
                    begin("proxy_plan");
                }
                ParseStage::Proxies(raw, groups) => {
                    begin("proxy_graph");
                    proxies = Some(Box::new(ProxyRegistry::prepare(
                        raw,
                        Some(groups),
                        None,
                        None,
                        home,
                    )?));
                    begin("listeners");
                }
                ParseStage::Rules(raw) => {
                    begin("rules_and_policies");
                    let loader = match raw.geodata_loader.as_str() {
                        "memc" => "memconservative",
                        value => value,
                    };
                    let matcher = match SiteMatcherKind::parse(&raw.geosite_matcher) {
                        SiteMatcherKind::Mph => "mph",
                        SiteMatcherKind::Succinct => "succinct",
                    };
                    progress.geodata = Some((loader.to_owned(), matcher));
                }
            }
            Ok(())
        })?;
        Ok(Self {
            config,
            proxies: proxies.expect("proxy stage precedes successful parsing"),
        })
    }

    pub fn config(&self) -> &ValidatedConfig {
        &self.config
    }

    pub fn enable_geodata(&mut self) {
        self.config.raw.geodata_mode = true;
    }

    /// Run the CLI dry run without exposing a partially activated tunnel.
    /// `begin` observes stage boundaries, including the stage that fails.
    pub fn validate(
        bytes: &[u8],
        home: &Path,
        force_geodata: bool,
        progress: &mut TestProgress,
        begin: &mut dyn FnMut(&'static str),
    ) -> Result<(), ConfigError> {
        let mut test = Self::parse_observed(bytes, home, progress, begin)?;
        if force_geodata {
            test.enable_geodata();
        }
        begin("geodata");
        let runtime = if Tunnel::needs_geodata(test.config()) {
            // No relay workers are needed for sequential geodata preparation.
            // File checks and matcher loading still run on the blocking pool.
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .map_err(|error| error.to_string())?;
            runtime.block_on(Tunnel::prepare_geodata(test.config(), home))?;
            Some(runtime)
        } else {
            None
        };
        begin("runtime_state");
        let tunnel = test.build_inner(home, progress, true)?;
        if let Some(runtime) = runtime {
            begin("provider_payloads");
            runtime.block_on(tunnel.prepare_rule_provider_payloads());
        }
        begin("teardown");
        Ok(())
    }

    pub fn build(
        self,
        home: &Path,
        progress: &mut TestProgress,
    ) -> Result<Arc<Tunnel>, ConfigError> {
        self.build_inner(home, progress, false)
    }

    fn build_inner(
        mut self,
        home: &Path,
        progress: &mut TestProgress,
        validation_only: bool,
    ) -> Result<Arc<Tunnel>, ConfigError> {
        let rules = std::mem::take(&mut self.config.rules);
        Tunnel::build(
            &self.config.raw,
            rules,
            Some(&self.config),
            None,
            TunnelContinuity::ConfigTest {
                proxies: self.proxies,
                warn: &mut |message| progress.warnings.push(message),
                validation_only,
            },
            home,
            &mut |_| {},
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dry_run_still_checks_sniffer_after_rule_compilation() {
        let home = tempfile::tempdir().unwrap();
        let mut progress = TestProgress::default();
        let error = ConfigTest::validate(
            b"rules: ['MATCH,DIRECT']\nsniffer: {sniff: {INVALID: {ports: [443]}}}\n",
            home.path(),
            false,
            &mut progress,
            &mut |_| {},
        )
        .unwrap_err();
        assert_eq!(error.to_string(), "not find the sniffer[INVALID]");
    }

    #[test]
    fn building_a_queryable_tunnel_retains_routing_rules() {
        let home = tempfile::tempdir().unwrap();
        let mut progress = TestProgress::default();
        let test = ConfigTest::parse(
            b"rules: ['DOMAIN,example.test,REJECT', 'MATCH,DIRECT']\n",
            home.path(),
            &mut progress,
        )
        .unwrap();
        let tunnel = test.build(home.path(), &mut progress).unwrap();
        let rules = tunnel.rules_info();
        assert_eq!(rules[0].payload, "example.test");
        assert_eq!(rules[0].proxy, "REJECT");
        assert_eq!(rules[1].proxy, "DIRECT");
    }
}
