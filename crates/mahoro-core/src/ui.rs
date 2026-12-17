//! External UI distribution for the controller.

use std::fs;
use std::io::{self, Cursor, Read};
use std::path::{Component, Path, PathBuf};
use std::sync::Arc;

use flate2::read::MultiGzDecoder;
use tempfile::TempDir;

use crate::config::RawConfig;
use crate::resource::http::{HttpSettings, download_for_updater};
use crate::tunnel::Tunnel;

/// Updates the configured dashboard. On startup or reload, fills an empty directory.
pub async fn update(
    raw: &RawConfig,
    tunnel: &Arc<Tunnel>,
    home: &Path,
    automatic: bool,
) -> Result<(), String> {
    let base = if raw.external_ui.is_empty() {
        "ui"
    } else {
        &raw.external_ui
    };
    let target = home.join(base).join(&raw.external_ui_name);
    if automatic {
        if raw.external_ui.is_empty() && raw.external_ui_name.is_empty() {
            return Ok(());
        }
        if let Ok(mut entries) = tokio::fs::read_dir(&target).await
            && entries
                .next_entry()
                .await
                .is_ok_and(|entry| entry.is_some())
        {
            return Ok(());
        }
    }
    let archive = download_for_updater(&raw.external_ui_url, &HttpSettings::from(raw), tunnel)
        .await
        .map_err(|error| format!("can't download file: {error}"))?;
    let home = home.to_owned();
    tokio::task::spawn_blocking(move || install(&archive, &target, &home))
        .await
        .map_err(|error| error.to_string())?
}

fn install(data: &[u8], target: &Path, home: &Path) -> Result<(), String> {
    let target =
        resolve_target(target, home).map_err(|error| format!("prepare UI path failed: {error}"))?;
    let parent = target
        .parent()
        .ok_or("prepare UI path failed: no parent directory")?;
    let staging = tempfile::Builder::new()
        .prefix(".mahoro-ui-")
        .tempdir_in(parent)
        .map_err(|error| format!("prepare UI path failed: {error}"))?;
    let unpacked = staging.path().join("content");
    fs::create_dir(&unpacked).map_err(|error| format!("prepare UI path failed: {error}"))?;
    extract(data, &unpacked).map_err(|error| format!("can't extract compressed file: {error}"))?;
    let source =
        archive_root(&unpacked).map_err(|error| format!("move UI folder failed: {error}"))?;
    replace(&source, &target, staging)
}

fn resolve_target(target: &Path, home: &Path) -> io::Result<PathBuf> {
    let target = match target.canonicalize() {
        Ok(path) if path.is_dir() => path,
        Ok(_) => {
            return Err(io::Error::new(
                io::ErrorKind::NotADirectory,
                target.display().to_string(),
            ));
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            let parent = target.parent().ok_or(error)?;
            fs::create_dir_all(parent)?;
            parent
                .canonicalize()?
                .join(target.file_name().ok_or_else(|| {
                    io::Error::new(io::ErrorKind::InvalidInput, "missing UI directory name")
                })?)
        }
        Err(error) => return Err(error),
    };
    if home.canonicalize()?.starts_with(&target) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "UI path contains the data directory",
        ));
    }
    Ok(target)
}

fn extract(data: &[u8], staging: &Path) -> Result<(), String> {
    if data.starts_with(b"PK\x03\x04") {
        let mut archive =
            zip::ZipArchive::new(Cursor::new(data)).map_err(|error| error.to_string())?;
        for i in 0..archive.len() {
            let mut entry = archive.by_index(i).map_err(|error| error.to_string())?;
            let name = entry.name().map_err(|error| error.to_string())?;
            let file = archive_path(staging, Path::new(name.as_ref()))?;
            if entry.is_dir() {
                fs::create_dir_all(file).map_err(|error| error.to_string())?;
            } else if !entry.is_symlink() {
                let mode = entry.unix_mode();
                write_entry(&file, &mut entry, mode).map_err(|error| error.to_string())?;
            }
        }
    } else if data.starts_with(b"\x1f\x8b") {
        let mut archive = tar::Archive::new(MultiGzDecoder::new(data));
        for entry in archive.entries().map_err(|error| error.to_string())? {
            let mut entry = entry.map_err(|error| error.to_string())?;
            let file = archive_path(staging, &entry.path().map_err(|error| error.to_string())?)?;
            let entry_type = entry.header().entry_type();
            if entry_type.is_dir() {
                fs::create_dir_all(file).map_err(|error| error.to_string())?;
            } else if entry_type.is_file() {
                let mode = entry.header().mode().ok();
                write_entry(&file, &mut entry, mode).map_err(|error| error.to_string())?;
            }
        }
    } else {
        return Err("unknown or unsupported file type".to_owned());
    }
    Ok(())
}

fn archive_path(staging: &Path, path: &Path) -> Result<PathBuf, String> {
    if path
        .components()
        .any(|component| !matches!(component, Component::CurDir | Component::Normal(_)))
    {
        return Err(format!("invalid file path: {}", path.display()));
    }
    Ok(staging.join(path))
}

fn write_entry(path: &Path, entry: &mut impl Read, mode: Option<u32>) -> io::Result<()> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let mut file = fs::File::create(path)?;
    io::copy(entry, &mut file)?;
    #[cfg(unix)]
    if let Some(mode) = mode {
        use std::os::unix::fs::PermissionsExt;
        file.set_permissions(fs::Permissions::from_mode(mode & 0o777))?;
    }
    #[cfg(not(unix))]
    let _ = mode;
    Ok(())
}

fn archive_root(directory: &Path) -> io::Result<PathBuf> {
    let mut entries = fs::read_dir(directory)?;
    let first = entries.next().transpose()?.ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            "archive contains no files or directories",
        )
    })?;
    if entries.next().transpose()?.is_none() && first.file_type()?.is_dir() {
        Ok(first.path())
    } else {
        Ok(directory.to_owned())
    }
}

fn replace(source: &Path, target: &Path, staging: TempDir) -> Result<(), String> {
    let backup = staging.path().join("previous");
    let had_previous = match fs::rename(target, &backup) {
        Ok(()) => true,
        Err(error) if error.kind() == io::ErrorKind::NotFound => false,
        Err(error) => return Err(format!("move UI folder failed: {error}")),
    };
    if let Err(error) = fs::rename(source, target) {
        if had_previous && let Err(restore) = fs::rename(&backup, target) {
            let _ = staging.keep();
            return Err(format!(
                "move UI folder failed: {error}; restore failed: {restore}; backup at {}",
                backup.display()
            ));
        }
        return Err(format!("move UI folder failed: {error}"));
    }
    Ok(())
}
