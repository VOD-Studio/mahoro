//! The standalone CLI and Front Door share one dry-run path. Delay output
//! until the Front Door knows it can finish without rerunning the original.

use std::path::Path;
use std::process::ExitCode;

use mahoro_core::config::ConfigError;
use mahoro_core::tunnel::{ConfigTest, TestProgress, Tunnel};

use super::{
    ConfigSource, Flags, Settings, info, log_config_test_failure, log_line,
    print_config_test_result, report_config_init_error, runtime,
};

/// Handles a parsed `-t` request or leaves it to the reference process.
/// The caller retains any consumed stdin for that process.
pub fn try_run_config_test(flags: Flags, stdin: Option<&[u8]>) -> Option<ExitCode> {
    if !flags.enabled("t") {
        return None;
    }
    let settings = match Settings::new(flags, || Ok(stdin.unwrap_or_default().to_vec())) {
        Ok(settings) => settings,
        Err(error) => {
            if !error.is_empty() {
                eprintln!("{error}");
            }
            return Some(ExitCode::FAILURE);
        }
    };
    if let Err(error) = settings.initialize() {
        report_config_init_error(&error);
        return Some(ExitCode::FAILURE);
    }
    run(&settings, true).map(|success| {
        if success {
            ExitCode::SUCCESS
        } else {
            ExitCode::FAILURE
        }
    })
}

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

pub(super) fn run(settings: &Settings, allow_fallback: bool) -> Option<bool> {
    let mut progress = TestProgress::default();
    let result = check(settings, &mut progress);
    // Unsupported adapter constructors and undecoded YAML can still be
    // delegated. Later failures are native rule, host or DNS diagnostics.
    if allow_fallback
        && progress.geodata.is_none()
        && let Err(error) = &result
        && error.compatibility_diagnostic().is_none()
    {
        return None;
    }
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
        return Some(false);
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
    Some(true)
}
