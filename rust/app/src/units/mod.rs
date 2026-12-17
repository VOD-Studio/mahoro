//! Pure Rust command dispatcher (`rust/app/src/units/mod.rs`), lifted from the front door.

use std::process::ExitCode;

use clap::ArgMatches;

mod wildcard;

pub fn dispatch(command: &str, matches: &ArgMatches) -> Option<ExitCode> {
    match command {
        "mihomo" | "age" | "generate" | "convert-ruleset" => Some(wildcard::run(command, matches)),
        _ => None,
    }
}
