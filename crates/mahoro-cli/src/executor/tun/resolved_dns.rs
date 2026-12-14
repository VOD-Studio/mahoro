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
        let _ = dns.command("domain").arg("~.").status();
        let _ = dns.command("default-route").arg("true").status();
        let _ = dns
            .command("dns")
            .args(servers.iter().map(ToString::to_string))
            .status();
        Ok(Some(dns))
    }

    fn command(&self, operation: &str) -> Command {
        let mut command = Command::new(&self.executable);
        command
            .arg(operation)
            .arg(&self.name)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        command
    }
}

impl Drop for ResolvedDns {
    fn drop(&mut self) {
        let _ = self.command("revert").status();
    }
}
