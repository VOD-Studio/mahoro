//! Android's iptables is a system executable. Unprivileged services request
//! approval via the installed root manager only for explicit auto-redirect.

use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;

pub(super) struct Invocation {
    program: &'static str,
    args: Vec<String>,
}

impl Invocation {
    pub(super) fn new(program: &'static str, args: &[&str]) -> Self {
        Self {
            program,
            args: args.iter().map(|arg| (*arg).to_owned()).collect(),
        }
    }

    pub(super) fn run(&self) -> Result<Vec<u8>, String> {
        if is_root() {
            return crate::command::exec(self.program, &self.args)
                .map_err(|error| format!("{} {}: {error}", self.program, self.args.join(" ")));
        }
        let root_manager = root_manager().ok_or_else(|| {
            "initialize auto redirect: root permission is required for auto redirect".to_owned()
        })?;
        let command = self.shell_command();
        crate::command::exec(&root_manager.to_string_lossy(), &["-c", &command])
            .map_err(|error| format!("{command}: {error}"))
    }

    fn shell_command(&self) -> String {
        // The device name is user supplied. Preserve every argument boundary
        // across the shell used by Android root managers.
        let mut command = self.program.to_owned();
        for argument in &self.args {
            command.push_str(" '");
            command.push_str(&argument.replace('\'', "'\\''"));
            command.push('\'');
        }
        command
    }
}

#[allow(unsafe_code, reason = "libc exposes the process UID via getuid")]
fn is_root() -> bool {
    // SAFETY: getuid has no preconditions or pointer arguments.
    unsafe { libc::getuid() == 0 }
}

fn root_manager() -> Option<PathBuf> {
    let path = std::env::var_os("PATH").unwrap_or_default();
    std::env::split_paths(&path)
        .chain([PathBuf::from("/product/bin"), PathBuf::from("/system/bin")])
        .filter(|directory| directory.is_absolute())
        .map(|directory| directory.join("su"))
        .find(|path| {
            path.metadata()
                .is_ok_and(|meta| meta.is_file() && meta.permissions().mode() & 0o111 != 0)
        })
}

#[cfg(test)]
mod tests {
    use super::Invocation;

    #[test]
    fn root_manager_receives_one_argument_for_each_device_name() {
        let command = Invocation::new("/system/bin/iptables", &["-o", "a'b c", "-p", "tcp"]);
        assert_eq!(
            command.shell_command(),
            r"/system/bin/iptables '-o' 'a'\''b c' '-p' 'tcp'"
        );
    }
}
