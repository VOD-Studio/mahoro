//! Process invocation shared by lifecycle scripts and firewall setup.

use std::io::{self, Read};
use std::process::{Command, ExitStatus, Stdio};

#[cfg(target_os = "linux")]
pub(crate) fn exec_cmd(input: &str) -> Result<Vec<u8>, String> {
    let mut args: Vec<_> = input.split(' ').collect();
    if args.len() > 2 && input.contains('|') {
        let tail = args[2..].join(" ");
        args.truncate(2);
        args.push(&tail);
        return exec(args[0], &args[1..]);
    }
    exec(args[0], &args[1..])
}

pub(crate) fn exec_shell(script: &str) -> Result<Vec<u8>, String> {
    #[cfg(windows)]
    return exec("cmd.exe", &["/C", script]);
    #[cfg(not(windows))]
    exec("sh", &["-c", script])
}

pub(crate) fn exec(program: &str, args: &[impl AsRef<std::ffi::OsStr>]) -> Result<Vec<u8>, String> {
    combined_output(program, args).map_err(|error| match error.kind() {
        io::ErrorKind::NotFound if program.is_empty() => "exec: no command, ".to_owned(),
        io::ErrorKind::NotFound if !program.contains(['/', '\\']) => {
            format!("exec: {program:?}: executable file not found in $PATH, ")
        }
        _ => format!("fork/exec {program}: {error}, "),
    })?
}

fn combined_output(
    program: &str,
    args: &[impl AsRef<std::ffi::OsStr>],
) -> io::Result<Result<Vec<u8>, String>> {
    let (mut reader, writer) = io::pipe()?;
    let mut command = Command::new(program);
    command
        .args(args)
        .stdin(Stdio::null())
        .stdout(writer.try_clone()?)
        .stderr(writer);
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        command.creation_flags(CREATE_NO_WINDOW);
    }
    let mut child = command.spawn()?;
    drop(command);

    let mut output = Vec::new();
    let read = reader.read_to_end(&mut output);
    drop(reader);
    let status = child.wait()?;
    read?;
    Ok(if status.success() {
        Ok(output)
    } else {
        Err(format!(
            "{}, {}",
            status_text(status),
            String::from_utf8_lossy(&output)
        ))
    })
}

fn status_text(status: ExitStatus) -> String {
    if let Some(code) = status.code() {
        return format!("exit status {code}");
    }
    #[cfg(unix)]
    {
        use std::os::unix::process::ExitStatusExt;
        let reason = match status.signal() {
            Some(1) => "hangup",
            Some(2) => "interrupt",
            Some(3) => "quit",
            Some(6) => "aborted",
            Some(9) => "killed",
            Some(11) => "segmentation fault",
            Some(13) => "broken pipe",
            Some(14) => "alarm clock",
            Some(15) => "terminated",
            _ => return status.to_string(),
        };
        let core = if status.core_dumped() {
            " (core dumped)"
        } else {
            ""
        };
        format!("signal: {reason}{core}")
    }
    #[cfg(not(unix))]
    status.to_string()
}
