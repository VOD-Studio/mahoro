mod cli;
mod original;
mod units;

use std::ffi::OsString;
use std::process::ExitCode;

fn main() -> ExitCode {
    mahoro_common::local_time::initialize();
    original::report_fallbacks();
    let argv: Vec<OsString> = std::env::args_os().collect();
    let native = std::env::var_os("RUST_ANYTHING_MODE").is_none_or(|mode| mode != "old");
    if argv
        .get(1)
        .is_some_and(|command| command == "convert-ruleset")
    {
        // This command interprets every positional value literally, including `--`.
        if native
            && std::env::var_os("RUST_ANYTHING_UNIT_CONVERT_RULESET")
                .is_none_or(|mode| mode != "original")
        {
            return mahoro_cli::run_convert_ruleset(&argv[2..]);
        }
        return original::run(&argv[1..]);
    }
    if native && let Ok(matches) = cli::command().try_get_matches_from(&argv) {
        let (command, sub) = matches.subcommand().unwrap_or((cli::ROOT, &matches));
        if let Some(code) = units::dispatch(command, sub) {
            return code;
        }
    }
    original::run(&argv[1..])
}
