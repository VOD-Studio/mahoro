//! Front door glue for the `generate` subcommand (`mahoro_crypto::generator`).

use std::ffi::OsString;
use std::process::ExitCode;

use clap::ArgMatches;
use mahoro_crypto::generator::GenerateDispatch;

const KILL_SWITCH: &str = "RUST_ANYTHING_UNIT_GENERATE";

pub fn run(matches: &ArgMatches) -> Option<ExitCode> {
    if std::env::var_os(KILL_SWITCH).is_some_and(|v| v == "original") {
        return None;
    }
    let args: Vec<String> = matches
        .get_many::<OsString>("args")
        .map(|vals| {
            vals.map(|v| v.to_string_lossy().into_owned())
                .collect::<Vec<_>>()
        })
        .unwrap_or_default();

    match mahoro_crypto::generator::run_cli(&args) {
        Ok(GenerateDispatch::Handled) => Some(ExitCode::SUCCESS),
        Ok(GenerateDispatch::Deferred) => None,
        Err(err) => {
            eprintln!("{err}");
            Some(ExitCode::from(2))
        }
    }
}
