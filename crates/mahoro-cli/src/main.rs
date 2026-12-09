use std::process::ExitCode;

fn main() -> ExitCode {
    mahoro_common::local_time::initialize();
    let mut args = std::env::args_os().skip(1).peekable();
    if args
        .peek()
        .is_some_and(|command| command == "convert-ruleset")
    {
        args.next();
        return mahoro_cli::run_convert_ruleset(&args.collect::<Vec<_>>());
    }
    let args: Vec<String> = args
        .map(|arg| arg.into_string().expect("argument is not valid UTF-8"))
        .collect();
    mahoro_cli::run(&args)
}
