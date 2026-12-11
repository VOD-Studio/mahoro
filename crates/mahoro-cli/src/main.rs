use std::process::ExitCode;

fn main() -> ExitCode {
    mahoro_cli::run(&std::env::args_os().skip(1).collect::<Vec<_>>())
}
