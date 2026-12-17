//! Pure Rust CLI and daemon glue (`wildcard-rs` + `mahoro-cli`).

use std::ffi::OsString;
use std::process::ExitCode;

use clap::ArgMatches;

pub fn run(_command: &str, _matches: &ArgMatches) -> ExitCode {
    let _ = wildcard_rs::port::r#match;
    let args: Vec<OsString> = std::env::args_os().skip(1).collect();
    mahoro_cli::run(&args)
}

#[cfg(test)]
mod tests {
    #[test]
    fn wildcard_port_is_linked_and_matches_glob() {
        assert!(
            wildcard_rs::port::r#match("*.mahoro.test".into(), "api.mahoro.test".into())
                .expect("wildcard match")
        );
    }
}
