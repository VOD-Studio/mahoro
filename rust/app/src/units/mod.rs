//! Front door command dispatcher (`rust/app/src/units/mod.rs`).

mod age;

use std::process::ExitCode;

use clap::ArgMatches;

pub fn dispatch(command: &str, matches: &ArgMatches) -> Option<ExitCode> {
    match command {
        "age" => age::run(matches),
        _ => None,
    }
}
