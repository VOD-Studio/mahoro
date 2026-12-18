//! Per-link systemd-resolved settings for Linux TUN.

use std::io;
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::process::{Command, Stdio};

use ipnet::IpNet;
use mahoro_net::interfaces::tun_dns_servers;

pub(super) struct ResolvedDns {
    executable: PathBuf,
    name: String,
}

impl ResolvedDns {
    pub(super) fn apply(
        name: &str,
        mode: &str,
        auto_route: bool,
        inet4: &[IpNet],
        inet6: &[IpNet],
    ) -> io::Result<Option<Self>> {
        if mode == "disabled" || (mode.is_empty() && !auto_route) {
            return Ok(None);
        }
        let Some(paths) = std::env::var_os("PATH") else {
            return Ok(None);
        };
        let Some(executable) = std::env::split_paths(&paths)
            .map(|directory| directory.join("resolvectl"))
            .find(|path| {
                path.metadata()
                    .is_ok_and(|meta| meta.is_file() && meta.permissions().mode() & 0o111 != 0)
            })
        else {
            return Ok(None);
        };

        let servers = tun_dns_servers(inet4, inet6)?;

        let dns = Self {
            executable,
            name: name.to_owned(),
        };
        // Finish generation-specific writes before teardown can revert this interface.
        dns.run("domain", ["~."]);
        dns.run("default-route", ["true"]);
        dns.run("dns", servers.iter().map(ToString::to_string));
        Ok(Some(dns))
    }

    fn run<I, S>(&self, operation: &str, args: I)
    where
        I: IntoIterator<Item = S>,
        S: AsRef<std::ffi::OsStr>,
    {
        let mut command = self.command(operation);
        command.args(args);
        match command.output() {
            Ok(output) if output.status.success() => {}
            Ok(output) => {
                let stderr = String::from_utf8_lossy(&output.stderr);
                let stdout = String::from_utf8_lossy(&output.stdout);
                let detail = if !stderr.trim().is_empty() {
                    stderr.trim()
                } else {
                    stdout.trim()
                };
                let message = if detail.is_empty() {
                    format!(
                        "[TUN] set DNS configuration for interface {}: resolvectl {operation} exited with {}",
                        self.name, output.status
                    )
                } else {
                    format!(
                        "[TUN] set DNS configuration for interface {}: resolvectl {operation} exited with {}: {detail}",
                        self.name, output.status
                    )
                };
                crate::log_line("error", &message);
            }
            Err(error) => {
                crate::log_line(
                    "error",
                    &format!(
                        "[TUN] set DNS configuration for interface {}: {error}",
                        self.name
                    ),
                );
            }
        }
    }

    fn command(&self, operation: &str) -> Command {
        let mut command = Command::new(&self.executable);
        command.arg(operation).arg(&self.name).stdin(Stdio::null());
        command
    }
}

impl Drop for ResolvedDns {
    fn drop(&mut self) {
        let _ = self
            .command("revert")
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
    }
}
