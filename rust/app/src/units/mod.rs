//! Front door command dispatcher (`rust/app/src/units/mod.rs`).

mod age;
mod convert_ruleset;
mod generate;

use std::process::ExitCode;

use clap::ArgMatches;

pub fn dispatch(command: &str, matches: &ArgMatches) -> Option<ExitCode> {
    match command {
        "age" => age::run(matches),
        "convert-ruleset" => convert_ruleset::run(matches),
        "generate" => generate::run(matches),
        _ => None,
    }
}
