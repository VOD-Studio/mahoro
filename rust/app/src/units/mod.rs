//! Front door command dispatcher (`rust/app/src/units/mod.rs`).

mod age;
mod convert_ruleset;
mod generate;
mod test_config;

use std::ffi::OsString;
use std::process::ExitCode;

use clap::ArgMatches;

use crate::cli;

pub fn dispatch(command: &str, matches: &ArgMatches) -> Option<ExitCode> {
    match command {
        cli::ROOT => test_config::run(matches).or_else(|| run_daemon(matches)),
        "age" => age::run(matches),
        "convert-ruleset" => convert_ruleset::run(matches),
        "generate" => generate::run(matches),
        _ => None,
    }
}

fn run_daemon(matches: &ArgMatches) -> Option<ExitCode> {
    if std::env::var_os("RUST_ANYTHING_UNIT_DAEMON").is_some_and(|mode| mode == "original") {
        return None;
    }
    let args = matches
        .get_many::<OsString>("args")
        .into_iter()
        .flatten()
        .map(|arg| arg.to_str().map(str::to_owned))
        .collect::<Option<Vec<_>>>()?;
    mahoro_cli::try_run_daemon(&args)
}
