//! Front door command dispatcher (`rust/app/src/units/mod.rs`).

mod age;
mod generate;
mod test_config;

use std::ffi::OsString;
use std::io::{self, Read};
use std::process::ExitCode;

use clap::ArgMatches;

use crate::cli;

pub fn dispatch(command: &str, matches: &ArgMatches) -> Option<ExitCode> {
    match command {
        cli::ROOT => run_root(matches),
        "age" => age::run(matches),
        "generate" => generate::run(matches),
        _ => None,
    }
}

fn run_root(matches: &ArgMatches) -> Option<ExitCode> {
    let args = matches
        .get_many::<OsString>("args")
        .into_iter()
        .flatten()
        .map(|arg| arg.to_str().map(str::to_owned))
        .collect::<Option<Vec<_>>>()?;
    let flags = match mahoro_cli::Flags::parse(&args) {
        Ok(flags) => flags,
        Err(error) => return Some(ExitCode::from(error.report())),
    };
    mahoro_cli::try_run_version(&args)
        .or_else(|| test_config::run(&args, &flags))
        .or_else(|| {
            if std::env::var_os("RUST_ANYTHING_UNIT_DAEMON").is_some_and(|mode| mode == "original")
            {
                return None;
            }
            if !flags.enabled("t") && flags.value("f") == "-" && flags.value("config").is_empty() {
                let mut bytes = Vec::new();
                io::stdin().read_to_end(&mut bytes).ok()?;
                return mahoro_cli::try_run_daemon_from_stdin(&args, &bytes).or_else(|| {
                    let original_args: Vec<_> = args.iter().map(OsString::from).collect();
                    Some(crate::original::run_with_stdin(&original_args, &bytes))
                });
            }
            mahoro_cli::try_run_daemon(&args)
        })
}
