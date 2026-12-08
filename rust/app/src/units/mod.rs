//! Front door command dispatcher (`rust/app/src/units/mod.rs`).

mod age;
mod convert_ruleset;
mod generate;
mod test_config;

use std::process::ExitCode;

use clap::ArgMatches;

use crate::cli;

pub fn dispatch(command: &str, matches: &ArgMatches) -> Option<ExitCode> {
    match command {
        cli::ROOT => test_config::run(matches),
        "age" => age::run(matches),
        "convert-ruleset" => convert_ruleset::run(matches),
        "generate" => generate::run(matches),
        _ => None,
    }
}
