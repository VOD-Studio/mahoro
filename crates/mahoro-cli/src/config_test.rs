//! Validate configuration and report progress in CLI output order.

use std::path::Path;

use mahoro_core::config::ConfigError;
use mahoro_core::tunnel::{ConfigTest, TestProgress};

use super::{
    ConfigSource, Settings, info, log_config_test_failure, log_line, print_config_test_result,
};

fn check(
    settings: &Settings,
    progress: &mut TestProgress,
    begin: &mut dyn FnMut(&'static str),
) -> Result<(), ConfigError> {
    begin("input");
    let file;
    let bytes = match &settings.source {
        ConfigSource::Bytes(bytes) => bytes,
        ConfigSource::File(path) => {
            file = super::read_config_file(path)
                .map_err(|error| ConfigError::ReferenceDiagnostic(error.to_string()))?;
            &file
        }
    };
    ConfigTest::validate(
        bytes,
        &settings.home,
        settings.flags.enabled("m"),
        progress,
        begin,
    )
}

// Only the dedicated Linux benchmark enables stage measurements. Buffer the
// samples so printing them cannot contaminate subsequent stage measurements.
#[cfg(target_os = "linux")]
fn profiled(settings: &Settings, progress: &mut TestProgress) -> Result<(), ConfigError> {
    use std::os::unix::fs::FileExt;
    use std::time::Instant;

    let counter = std::env::var_os("MAHORO_BENCH_ALLOCATIONS")
        .and_then(|path| std::fs::File::open(path).ok());
    let mut samples = Vec::with_capacity(12);
    let mut mark = |name| {
        // First word of the benchmark-allocations.c shared counters.
        let count = counter.as_ref().and_then(|file| {
            let mut value = [0; 8];
            file.read_exact_at(&mut value, 0).ok()?;
            Some(u64::from_ne_bytes(value))
        });
        samples.push((name, Instant::now(), count));
    };
    let result = check(settings, progress, &mut mark);
    mark("end");
    for pair in samples.windows(2) {
        let (name, start, before) = pair[0];
        let (_, end, after) = pair[1];
        let ns = (end - start).as_nanos();
        if let (Some(before), Some(after)) = (before, after) {
            eprintln!("config-stage {name} {ns} {}", after - before);
        } else {
            eprintln!("config-stage {name} {ns}");
        }
    }
    result
}

pub(super) fn run(settings: &Settings) -> bool {
    let mut progress = TestProgress::default();
    #[cfg(target_os = "linux")]
    let result = if std::env::var_os("MAHORO_BENCH_CONFIG").is_some() {
        profiled(settings, &mut progress)
    } else {
        check(settings, &mut progress, &mut |_| {})
    };
    #[cfg(not(target_os = "linux"))]
    let result = check(settings, &mut progress, &mut |_| {});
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
