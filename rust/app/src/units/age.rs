//! Front door glue for the `age` subcommand (`mahoro_crypto::age`).

use std::ffi::OsString;
use std::process::ExitCode;

use clap::ArgMatches;

const KILL_SWITCH: &str = "RUST_ANYTHING_UNIT_AGE";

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

    match mahoro_crypto::age::run_cli(&args) {
        Ok(()) => Some(ExitCode::SUCCESS),
        Err(err) => {
            eprintln!("{err}");
            Some(ExitCode::from(2))
        }
    }
}
