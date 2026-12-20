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
        *progress = TestProgress::default();
        let mut proxies = None;
        let config = parse_with_home(bytes, Some(home), None, &mut |stage| {
            match stage {
                ParseStage::Start => progress.started = Some(Instant::now()),
                ParseStage::Proxies(raw, groups) => {
                    proxies = Some(Box::new(ProxyRegistry::prepare(
                        raw,
                        Some(groups),
                        None,
                        None,
                        home,
                    )?));
                }
                ParseStage::Rules(raw) => {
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

    pub fn build(
        self,
        home: &Path,
        progress: &mut TestProgress,
    ) -> Result<Arc<Tunnel>, ConfigError> {
        Tunnel::from_validated_config_with(
            &self.config,
            None,
            TunnelContinuity::ConfigTest {
                proxies: self.proxies,
                warn: &mut |message| progress.warnings.push(message),
            },
            home,
        )
    }
}
