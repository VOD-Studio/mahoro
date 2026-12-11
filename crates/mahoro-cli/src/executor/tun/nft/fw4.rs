//! Owns the OpenWrt firewall4 include associated with an nftables TUN redirect.

use std::fs::{self, OpenOptions};
use std::io::Write;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::PathBuf;
use std::process::{Command, Stdio};

use super::{find_program, warn};

const RULE_PATH: &str = "/etc/nftables.d/0-mihomo-auto-redirect.nft";

pub(super) struct IncludeFile {
    executable: PathBuf,
    identity: (u64, u64),
}

impl IncludeFile {
    pub(super) fn install(device: &str) -> Result<Option<Self>, String> {
        let Some(executable) = find_program("fw4") else {
            return Ok(None);
        };
        let present = Command::new("nft")
            .args(["list", "table", "inet", "fw4"])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .is_ok_and(|status| status.success());
        if !present {
            return Ok(None);
        }

        let name = serde_json::to_string(device).map_err(|error| error.to_string())?;
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o644)
            .open(RULE_PATH)
            .map_err(|error| format!("write fw4 rules: {error}"))?;
        let metadata = file
            .metadata()
            .map_err(|error| format!("stat fw4 rules: {error}"))?;
        let include = Self {
            executable,
            identity: (metadata.dev(), metadata.ino()),
        };
        for chain in ["input", "forward"] {
            writeln!(
                file,
                "chain {chain} {{\n\ttype filter hook {chain} priority filter; policy accept;\n\tiifname {name} counter accept comment \"!mihomo: Accept traffic from tun\"\n\toifname {name} counter accept comment \"!mihomo: Accept traffic from tun\"\n}}"
            )
            .map_err(|error| format!("write fw4 rules: {error}"))?;
        }
        drop(file);
        include.reload()?;
        Ok(Some(include))
    }

    fn reload(&self) -> Result<(), String> {
        let output = Command::new(&self.executable)
            .arg("reload")
            .output()
            .map_err(|error| format!("reload fw4 rules: {error}"))?;
        if output.status.success() {
            return Ok(());
        }
        let detail = if output.stderr.is_empty() {
            &output.stdout
        } else {
            &output.stderr
        };
        Err(format!(
            "reload fw4 rules: {} {}",
            output.status,
            String::from_utf8_lossy(detail).trim()
        ))
    }
}

impl Drop for IncludeFile {
    fn drop(&mut self) {
        let ours = fs::symlink_metadata(RULE_PATH)
            .is_ok_and(|metadata| (metadata.dev(), metadata.ino()) == self.identity);
        if ours {
            let result = fs::remove_file(RULE_PATH)
                .map_err(|error| format!("remove fw4 rules: {error}"))
                .and_then(|()| self.reload());
            if let Err(error) = result {
                warn("clean up TUN fw4 include", &error);
            }
        }
    }
}
