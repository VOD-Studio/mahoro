//! Per-link systemd-resolved settings for Linux TUN.

use std::io;
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::process::{Command, Stdio};

use ipnet::IpNet;
use mahoro_net::interfaces::auto_route::next_address_on_link;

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

        let prefixes = [inet4.first(), inet6.first()];
        let servers: Vec<_> = prefixes
            .into_iter()
            .flatten()
            .filter_map(|prefix| next_address_on_link(*prefix))
            .map(|address| address.to_string())
            .collect();
        if servers.is_empty()
            && let Some(prefix) = prefixes.into_iter().flatten().next()
        {
            let family = if prefix.addr().is_ipv4() {
                "IPv4"
            } else {
                "IPv6"
            };
            return Err(io::Error::other(format!(
                "no {family} server configured and no usable next address in {prefix} for DNS"
            )));
        }

        let dns = Self {
            executable,
            name: name.to_owned(),
        };
        // Finish generation-specific writes before teardown can revert this interface.
        let _ = dns.command("domain").arg("~.").status();
        let _ = dns.command("default-route").arg("true").status();
        let _ = dns.command("dns").args(servers).status();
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
