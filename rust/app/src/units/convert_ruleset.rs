//! Front door glue for the `convert-ruleset` subcommand (`mahoro_rules::mrs`).
//! Reference output is preserved for streaming frames through fallback.

use std::ffi::OsString;
use std::process::ExitCode;

use clap::ArgMatches;

const KILL_SWITCH: &str = "RUST_ANYTHING_UNIT_CONVERT_RULESET";

pub fn run(matches: &ArgMatches) -> Option<ExitCode> {
    if std::env::var_os(KILL_SWITCH).is_some_and(|v| v == "original") {
        return None;
    }
    let args = matches
        .get_many::<OsString>("args")?
        .map(|arg| arg.to_str().map(str::to_owned))
        .collect::<Option<Vec<_>>>()?;

    let result = match args.get(1).map(String::as_str) {
        Some("mrs") => mahoro_rules::mrs::run_cli(&args),
        Some("text" | "yaml") => mahoro_rules::mrs::try_run_single_block_encoding(&args)?,
        _ => return None,
    };
    match result {
        Ok(()) => Some(ExitCode::SUCCESS),
        Err(err) => {
            eprintln!("{err}");
            Some(ExitCode::from(2))
        }
    }
}
