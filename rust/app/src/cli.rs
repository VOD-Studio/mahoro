use std::ffi::OsString;

use clap::{Arg, Command, value_parser};

/// The command `units::dispatch` gets when argv names no subcommand.
pub const ROOT: &str = "mihomo";

fn rest() -> Arg {
    Arg::new("args")
        .num_args(0..)
        .trailing_var_arg(true)
        .allow_hyphen_values(true)
        .value_parser(value_parser!(OsString))
}

/// Routes argv to a command in the lifted pure-Rust binary.
pub fn command() -> Command {
    Command::new(ROOT)
        .disable_help_flag(true)
        .disable_version_flag(true)
        .disable_help_subcommand(true)
        .args_conflicts_with_subcommands(true)
        .arg(rest())
        .subcommand(Command::new("age").disable_help_flag(true).arg(rest()))
        .subcommand(
            Command::new("convert-ruleset")
                .disable_help_flag(true)
                .arg(rest()),
        )
        .subcommand(Command::new("generate").disable_help_flag(true).arg(rest()))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn route(argv: &[&str]) -> String {
        let matches = command()
            .try_get_matches_from(argv)
            .unwrap_or_else(|err| panic!("failed to parse {argv:?}: {err}"));
        matches
            .subcommand()
            .map_or(ROOT, |(name, _)| name)
            .to_owned()
    }

    #[test]
    fn routes_root_subcommands_and_passthrough_flags() {
        assert_eq!(route(&["mihomo"]), "mihomo");
        assert_eq!(route(&["mihomo", "-v"]), "mihomo");
        assert_eq!(route(&["mihomo", "-h"]), "mihomo");
        assert_eq!(route(&["mihomo", "--help"]), "mihomo");
        assert_eq!(route(&["mihomo", "-t", "-f", "-"]), "mihomo");
        assert_eq!(route(&["mihomo", "--unknown-flag", "x"]), "mihomo");
        assert_eq!(route(&["mihomo", "--", "-f", "config.yaml"]), "mihomo");
        assert_eq!(route(&["mihomo", "age", "convert", "key"]), "age");
        assert_eq!(route(&["mihomo", "generate", "uuid"]), "generate");
        assert_eq!(
            route(&[
                "mihomo",
                "convert-ruleset",
                "domain",
                "text",
                "--",
                "-in",
                "out"
            ]),
            "convert-ruleset"
        );
    }
}
