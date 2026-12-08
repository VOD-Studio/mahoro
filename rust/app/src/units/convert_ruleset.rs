//! Front door glue for the `convert-ruleset` subcommand (`mahoro_rules::mrs`).
//!
//! Currently wires `mrs` → text dump natively (100% byte-identical); `text`/`yaml` → `.mrs`
//! output uses libzstd framing vs Go's `klauspost/compress/zstd` framing (decompressed payloads
//! are byte-for-byte identical, compressed container bytes differ), so encoding cases defer to
//! the reference binary until the user approves equivalence policy for compressed `.mrs` cases.

use std::ffi::OsString;
use std::process::ExitCode;

use clap::ArgMatches;

const KILL_SWITCH: &str = "RUST_ANYTHING_UNIT_CONVERT_RULESET";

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

    // Only intercept `mrs` export (text output) until compressed-frame replay policy is approved.
    if args.get(1).map(String::as_str) != Some("mrs") {
        return None;
    }

    match mahoro_rules::mrs::run_cli(&args) {
        Ok(()) => Some(ExitCode::SUCCESS),
        Err(err) => {
            eprintln!("{err}");
            Some(ExitCode::from(2))
        }
    }
}
