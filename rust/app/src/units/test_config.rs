//! Front Door routing for root CLI `-t` configuration tests.

use std::ffi::OsString;
use std::io::Read;
use std::process::ExitCode;

use mahoro_cli::Flags;

pub fn run(args: &[OsString], flags: Flags) -> Option<ExitCode> {
    if std::env::var_os("RUST_ANYTHING_UNIT_CONFIG").is_some_and(|mode| mode == "original") {
        return None;
    }
    if flags.value_os("f") == "-" && flags.value_os("config").is_empty() {
        let mut input = Vec::new();
        std::io::stdin().read_to_end(&mut input).ok()?;
        return mahoro_cli::try_run_config_test(flags, Some(&input))
            .or_else(|| Some(crate::original::run_with_stdin(args, &input)));
    }
    mahoro_cli::try_run_config_test(flags, None)
}
