//! Download and install a Mahoro daemon release.

use std::fs;
use std::io::{self, Cursor, Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use flate2::read::MultiGzDecoder;
use tempfile::NamedTempFile;
use url::Url;

use crate::resource::http::download_core_release_file;
use crate::tunnel::Tunnel;

const VERSION_LIMIT: u64 = 4096;
const PACKAGE_LIMIT: u64 = 32 * 1024 * 1024;

/// Release inputs for a controller-triggered update.
pub struct CoreUpdate<'a> {
    pub release_root: &'a str,
    pub current_version: &'a str,
    pub asset_base: &'a str,
    pub channel: &'a str,
    pub force: bool,
}

impl CoreUpdate<'_> {
    fn release_url(&self) -> Result<Url, String> {
        let alpha = match self.channel.to_ascii_lowercase().as_str() {
            "release" => false,
            "alpha" => true,
            _ => {
                self.current_version.starts_with("alpha")
                    || self
                        .current_version
                        .split_once('-')
                        .is_some_and(|(_, suffix)| suffix.starts_with("alpha"))
            }
        };
        let channel_dir = if alpha {
            "download/Prerelease-Alpha/"
        } else {
            "latest/download/"
        };
        Url::parse(self.release_root)
            .and_then(|root| root.join(channel_dir))
            .map_err(|error| error.to_string())
    }

    /// Installs a release only after downloading and staging it successfully.
    pub async fn install(
        self,
        executable: PathBuf,
        tunnel: &Arc<Tunnel>,
        agent: &str,
    ) -> Result<(), String> {
        let permissions = tokio::fs::metadata(&executable)
            .await
            .map_err(|error| format!("check currentExePath {executable:?}: {error}"))?
            .permissions();
        let release = self.release_url()?;
        let version_url = release
            .join("version.txt")
            .map_err(|error| error.to_string())?;
        let version = download_core_release_file(
            version_url,
            tunnel,
            agent,
            Duration::from_secs(5),
            VERSION_LIMIT,
        )
        .await
        .and_then(|bytes| parse_version(&bytes).map(str::to_owned))
        .map_err(|error| format!("get latest version: {error}"))?;
        if !self.force && compare_version(&version) == compare_version(self.current_version) {
            return Err(format!(
                "update error: already using latest version {}",
                self.current_version
            ));
        }
        let extension = if cfg!(windows) { "zip" } else { "gz" };
        let asset = format!("{}-{version}.{extension}", self.asset_base);
        let package_url = release.join(&asset).map_err(|error| error.to_string())?;
        let package = download_core_release_file(
            package_url,
            tunnel,
            agent,
            Duration::from_secs(90),
            PACKAGE_LIMIT,
        )
        .await
        .map_err(|error| format!("downloading: {error}"))?;
        let asset_base = self.asset_base.to_owned();
        tokio::task::spawn_blocking(move || replace(executable, permissions, package, &asset_base))
            .await
            .map_err(|error| error.to_string())?
    }
}

fn parse_version(bytes: &[u8]) -> Result<&str, String> {
    let version = std::str::from_utf8(bytes)
        .map_err(|error| error.to_string())?
        .trim_end_matches(['\r', '\n']);
    if !version
        .as_bytes()
        .first()
        .is_some_and(u8::is_ascii_alphanumeric)
        || !version
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b".+_-".contains(&byte))
    {
        return Err("invalid release version".to_owned());
    }
    Ok(version)
}

fn compare_version(version: &str) -> &str {
    version.strip_prefix('v').unwrap_or(version)
}

fn replace(
    executable: PathBuf,
    permissions: fs::Permissions,
    package: Vec<u8>,
    asset_base: &str,
) -> Result<(), String> {
    let parent = executable
        .parent()
        .ok_or("executable has no parent directory")?;
    let mut staged = NamedTempFile::new_in(parent).map_err(|error| format!("staging: {error}"))?;
    unpack(&package, staged.as_file_mut(), asset_base)
        .and_then(|()| staged.as_file().set_permissions(permissions))
        .map_err(|error| format!("unpacking: {error}"))?;
    #[cfg(target_os = "macos")]
    sign_if_needed(staged.path()).map_err(|error| format!("unpacking: {error}"))?;
    staged
        .as_file()
        .sync_all()
        .map_err(|error| format!("staging: {error}"))?;

    let backup_dir = parent.join("meta-backup");
    fs::create_dir_all(&backup_dir).map_err(|error| format!("backuping: {error}"))?;
    let backup = backup_dir.join(
        executable
            .file_name()
            .ok_or("missing executable file name")?,
    );
    install_staged(staged, &executable, &backup)
}

fn unpack(package: &[u8], destination: &mut fs::File, asset_base: &str) -> io::Result<()> {
    if cfg!(windows) {
        let mut archive = zip::ZipArchive::new(Cursor::new(package))?;
        let filename = format!("{asset_base}.exe");
        let mut entry = archive.by_name(&filename)?;
        io::copy(&mut entry, destination)?;
    } else {
        io::copy(&mut MultiGzDecoder::new(package), destination)?;
    }
    destination.seek(SeekFrom::Start(0))?;
    let mut header = [0; 4];
    destination.read_exact(&mut header)?;
    let valid = if cfg!(windows) {
        header.starts_with(b"MZ")
    } else if cfg!(target_os = "macos") {
        matches!(
            u32::from_be_bytes(header),
            0xfeedface | 0xcefaedfe | 0xfeedfacf | 0xcffaedfe | 0xcafebabe | 0xcafebabf
        )
    } else {
        header == *b"\x7fELF"
    };
    if !valid {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "release file is not an executable",
        ));
    }
    Ok(())
}

#[cfg(not(windows))]
fn install_staged(staged: NamedTempFile, executable: &Path, backup: &Path) -> Result<(), String> {
    let parent = backup
        .parent()
        .ok_or("backup path has no parent directory")?;
    let temporary_backup =
        NamedTempFile::new_in(parent).map_err(|error| format!("backuping: {error}"))?;
    fs::copy(executable, temporary_backup.path())
        .and_then(|_| temporary_backup.as_file().sync_all())
        .map_err(|error| format!("backuping: {error}"))?;
    temporary_backup
        .persist(backup)
        .map_err(|error| format!("backuping: {error}"))?;
    staged
        .persist(executable)
        .map_err(|error| format!("replacing: {error}"))?;
    Ok(())
}

#[cfg(windows)]
fn install_staged(staged: NamedTempFile, executable: &Path, backup: &Path) -> Result<(), String> {
    fs::rename(executable, backup).map_err(|error| format!("backuping: {error}"))?;
    if let Err(error) = staged.persist(executable) {
        fs::rename(backup, executable)
            .map_err(|rollback| format!("replacing: {error}, restoring backup: {rollback}"))?;
        return Err(format!("replacing: {error}"));
    }
    Ok(())
}

#[cfg(target_os = "macos")]
fn sign_if_needed(path: &Path) -> io::Result<()> {
    use std::process::Command;
    let status = Command::new("/usr/bin/codesign")
        .arg("--verify")
        .arg(path)
        .output()?;
    if status.status.success() {
        return Ok(());
    }
    let result = Command::new("/usr/bin/codesign")
        .args(["--force", "--sign", "-"])
        .arg(path)
        .output()?;
    if !result.status.success() {
        return Err(io::Error::other(String::from_utf8_lossy(&result.stderr)));
    }
    Ok(())
}
