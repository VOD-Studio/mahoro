//! Validate configuration and report progress in CLI output order.

use std::path::Path;

use mahoro_core::config::ConfigError;
use mahoro_core::tunnel::{ConfigTest, TestProgress, Tunnel};

use super::{
    ConfigSource, Settings, info, log_config_test_failure, log_line, print_config_test_result,
    runtime,
};

fn check(settings: &Settings, progress: &mut TestProgress) -> Result<(), ConfigError> {
    let file;
    let bytes = match &settings.source {
        ConfigSource::Bytes(bytes) => bytes,
        ConfigSource::File(path) => {
            file = super::read_config_file(path)
                .map_err(|error| ConfigError::ReferenceDiagnostic(error.to_string()))?;
            &file
        }
    };
    let mut test = ConfigTest::parse(bytes, &settings.home, progress)?;
    if settings.flags.enabled("m") {
        test.enable_geodata();
    }
    let runtime = Tunnel::needs_geodata(test.config())
        .then(runtime)
        .transpose()?;
    if let Some(runtime) = &runtime {
        runtime.block_on(Tunnel::prepare_geodata(test.config(), &settings.home))?;
    }
    let tunnel = test.build(&settings.home, progress)?;
    if let Some(runtime) = runtime {
        runtime.block_on(tunnel.prepare_rule_provider_payloads());
    }
    Ok(())
}

pub(super) fn run(settings: &Settings) -> bool {
    let mut progress = TestProgress::default();
    let result = check(settings, &mut progress);
    let display = match &settings.source {
        ConfigSource::File(path) => Some(path.as_path()),
        ConfigSource::Bytes(_) => None,
    };
    if progress.started.is_some() {
        info("Start initial configuration in progress");
    }
    if let Some((loader, matcher)) = progress.geodata {
        info(&format!("Geodata Loader mode: {loader}"));
        info(&format!("Geosite Matcher implementation: {matcher}"));
    }
    for message in progress.warnings {
        log_line("warning", &message);
    }
    if let Err(error) = result {
        log_config_test_failure(&error.to_string());
        print_config_test_result(display, false);
        return false;
    }
    let elapsed = progress
        .started
        .expect("successful parse started")
        .elapsed();
    info(&format!(
        "Initial configuration complete, total time: {}ms",
        elapsed.as_millis()
    ));
    print_config_test_result(Some(display.unwrap_or(Path::new("config.yaml"))), true);
    true
}
