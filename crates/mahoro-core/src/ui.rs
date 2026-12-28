//! External UI distribution for the controller.

use std::cell::Cell;
use std::fs;
use std::io::{self, Read};
use std::path::{Component, Path, PathBuf};
use std::sync::Arc;

use tempfile::TempDir;

use crate::config::RawConfig;
use crate::core_update::{Gzip, copy_expanded, invalid, open_zip};
use crate::resource::http::{HttpSettings, download_for_updater};
use crate::tunnel::Tunnel;

const MAX_BYTES: u64 = 128 * 1024 * 1024;
const MAX_ENTRIES: usize = 8192;
const MAX_DEPTH: usize = 32;
const MAX_COMPONENTS: usize = 65536;
const TAR_HEADER_LIMIT: u64 = 64 * 1024;
const TAR_OVERHEAD: u64 = 32 * 1024 * 1024;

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
    tokio::task::spawn_blocking(move || install(&archive, &target, &home, MAX_BYTES, MAX_ENTRIES))
        .await
        .map_err(|error| error.to_string())?
}

fn install(
    data: &[u8],
    target: &Path,
    home: &Path,
    bytes: u64,
    entries: usize,
) -> Result<(), String> {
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
    extract(data, &unpacked, bytes, entries)
        .map_err(|error| format!("can't extract compressed file: {error}"))?;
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

struct Extraction<'a> {
    staging: &'a Path,
    remaining: u64,
    components: usize,
    has_content: bool,
}

fn extract(data: &[u8], staging: &Path, bytes: u64, entries: usize) -> io::Result<()> {
    let mut output = Extraction {
        staging,
        remaining: bytes,
        components: MAX_COMPONENTS,
        has_content: false,
    };
    if data.starts_with(b"PK\x03\x04") {
        let mut archive = open_zip(data, entries)?;
        for i in 0..archive.len() {
            let mut entry = archive.by_index(i)?;
            let path = output.path(Path::new(entry.name()?.as_ref()))?;
            let size = entry.size();
            if entry.is_dir() || entry.is_symlink() {
                output.skip_entry(&path, entry.is_dir(), &mut entry, size)?;
            } else {
                let mode = entry.unix_mode();
                output.write_entry(&path, &mut entry, size, mode)?;
            }
        }
    } else if data.starts_with(b"\x1f\x8b") {
        extract_tar(data, &mut output, entries)?;
    } else {
        return Err(invalid("unknown or unsupported file type"));
    }
    if !output.has_content {
        return Err(invalid("archive contains no non-empty regular files"));
    }
    Ok(())
}

// tar consumes GNU long names, PAX records and sparse maps inside next(),
// before the caller can inspect an entry. Cap each such read independently
// of the overall decompression budget.
struct TarReader<'a, R> {
    inner: R,
    allowance: &'a Cell<u64>,
}

impl<R: Read> Read for TarReader<'_, R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let left = self.allowance.get();
        if left == 0 && !buf.is_empty() {
            return Err(invalid("tar metadata exceeds size limit"));
        }
        let n = (&mut self.inner).take(left).read(buf)?;
        self.allowance.set(left - n as u64);
        Ok(n)
    }
}

fn extract_tar(data: &[u8], output: &mut Extraction<'_>, entries: usize) -> io::Result<()> {
    let allowance = Cell::new(TAR_HEADER_LIMIT);
    let mut archive = tar::Archive::new(TarReader {
        inner: Gzip::new(data).take(output.remaining + TAR_OVERHEAD + 1),
        allowance: &allowance,
    });
    for (i, entry) in archive.entries()?.enumerate() {
        if i >= entries {
            return Err(invalid("too many archive entries"));
        }
        let mut entry = entry?;
        let path = output.path(&entry.path()?)?;
        let kind = entry.header().entry_type();
        if kind.is_gnu_sparse() {
            return Err(invalid("unsupported sparse tar entry"));
        }
        let size = entry.size();
        allowance.set(size);
        if kind.is_file() {
            let mode = entry.header().mode()?;
            output.write_entry(&path, &mut entry, size, Some(mode))?;
        } else {
            output.skip_entry(&path, kind.is_dir(), &mut entry, size)?;
        }
        allowance.set(TAR_HEADER_LIMIT);
    }

    // tar stops at the first zero block (or EOF). Require the second one,
    // then drain all padding through the gzip decoder to verify its trailer.
    let mut stream = archive.into_inner().inner;
    stream.set_limit(stream.limit().saturating_sub(output.remaining));
    let mut buf = [0; 8192];
    let mut padding = 0;
    loop {
        let n = stream.read(&mut buf)?;
        if n == 0 {
            break;
        }
        if buf[..n].iter().any(|&byte| byte != 0) {
            return Err(invalid("invalid tar end marker"));
        }
        padding += n;
    }
    if stream.limit() == 0 {
        return Err(invalid("expanded tar stream exceeds size limit"));
    }
    if padding < 512 || !padding.is_multiple_of(512) {
        return Err(invalid("truncated tar end marker"));
    }
    Ok(())
}

impl Extraction<'_> {
    fn path(&mut self, path: &Path) -> io::Result<PathBuf> {
        if path.as_os_str().len() > 4096 {
            return Err(invalid("archive path too long"));
        }
        let mut depth = 0;
        for component in path.components() {
            match component {
                Component::CurDir => continue,
                Component::Normal(_) => depth += 1,
                _ => {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        format!("invalid file path: {}", path.display()),
                    ));
                }
            }
        }
        if depth > MAX_DEPTH || depth > self.components {
            return Err(invalid("archive exceeds path component limit"));
        }
        // Count implicit directories too, not just explicit directory entries.
        self.components -= depth;
        Ok(self.staging.join(path))
    }

    fn skip_entry(
        &mut self,
        path: &Path,
        directory: bool,
        entry: &mut impl Read,
        size: u64,
    ) -> io::Result<()> {
        copy_expanded(entry, &mut io::sink(), &mut self.remaining, Some(size))?;
        if directory {
            fs::create_dir_all(path)?;
        }
        Ok(())
    }

    fn write_entry(
        &mut self,
        path: &Path,
        entry: &mut impl Read,
        size: u64,
        mode: Option<u32>,
    ) -> io::Result<()> {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)?;
        }
        let mut file = fs::File::create_new(path)?;
        copy_expanded(entry, &mut file, &mut self.remaining, Some(size))?;
        #[cfg(unix)]
        if let Some(mode) = mode {
            use std::os::unix::fs::PermissionsExt;
            file.set_permissions(fs::Permissions::from_mode(mode & 0o777))?;
        }
        #[cfg(not(unix))]
        let _ = mode;
        file.sync_all()?;
        self.has_content |= size != 0;
        Ok(())
    }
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
    // Keep both renames and any rollback indivisible with respect to another
    // worker, even if an async caller was cancelled during spawn_blocking.
    static COMMIT: parking_lot::Mutex<()> = parking_lot::Mutex::new(());
    let commit = COMMIT.lock();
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
    drop(commit);
    staging
        .close()
        .map_err(|error| format!("UI installed but cleanup failed: {error}"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use flate2::{Compression, write::GzEncoder};
    use std::io::{Cursor, Write};
    use zip::write::SimpleFileOptions;

    fn gzip(data: &[u8]) -> Vec<u8> {
        let mut encoder = GzEncoder::new(Vec::new(), Compression::fast());
        encoder.write_all(data).unwrap();
        encoder.finish().unwrap()
    }

    fn tar(files: &[(&str, &[u8])]) -> Vec<u8> {
        let mut builder = tar::Builder::new(Vec::new());
        for &(name, data) in files {
            let mut header = tar::Header::new_gnu();
            if name.ends_with('/') {
                header.set_entry_type(tar::EntryType::Directory);
            }
            header.set_mode(0o644);
            header.set_size(data.len() as u64);
            builder.append_data(&mut header, name, data).unwrap();
        }
        builder.into_inner().unwrap()
    }

    fn bundle(files: &[(&str, &[u8])], zip: bool) -> Vec<u8> {
        if !zip {
            return gzip(&tar(files));
        }
        let mut writer = zip::ZipWriter::new(Cursor::new(Vec::new()));
        for &(name, data) in files {
            let options = SimpleFileOptions::default();
            if name.ends_with('/') {
                writer.add_directory(name, options).unwrap();
            } else {
                writer.start_file(name, options).unwrap();
                writer.write_all(data).unwrap();
            }
        }
        writer.finish().unwrap().into_inner()
    }

    fn check_recovery(bad: &[u8], zip: bool, error: &str) {
        let home = tempfile::tempdir().unwrap();
        let target = home.path().join("panel");
        fs::create_dir(&target).unwrap();
        let page = target.join("index.html");
        fs::write(&page, "old").unwrap();
        let attempt = |data| install(data, &target, home.path(), 5, 2);
        let message = attempt(bad).unwrap_err();
        assert!(message.contains(error), "{message}");
        assert_eq!(fs::read(&page).unwrap(), b"old");
        assert_eq!(fs::read_dir(home.path()).unwrap().count(), 1);

        let good = bundle(&[("ui/index.html", b"new"), ("ui/app.js", b"ok")], zip);
        attempt(&good).unwrap();
        assert_eq!(fs::read(&page).unwrap(), b"new");
        assert_eq!(fs::read(target.join("app.js")).unwrap(), b"ok");
        assert_eq!(fs::read_dir(home.path()).unwrap().count(), 1);
    }

    #[test]
    fn archive_limits_preserve_dashboard_and_allow_exact_limit_recovery() {
        for zip in [true, false] {
            let deep = format!("{}page", "x/".repeat(MAX_DEPTH));
            check_recovery(
                &bundle(&[("index.html", b"new"), ("app.js", b"123")], zip),
                zip,
                "size limit",
            );
            check_recovery(
                &bundle(&[("index.html", b"x"), ("x/", b""), ("y/", b"")], zip),
                zip,
                "too many archive entries",
            );
            check_recovery(&bundle(&[(&deep, b"x")], zip), zip, "path component");
            check_recovery(
                &bundle(&[("empty/", b""), ("empty/index.html", b"")], zip),
                zip,
                "no non-empty",
            );
            let mut truncated = bundle(&[("index.html", b"new")], zip);
            truncated.pop();
            check_recovery(&truncated, zip, "can't extract");
        }
    }

    #[test]
    fn corrupt_entries_and_tar_metadata_never_publish_partial_content() {
        let mut zip = bundle(&[("index.html", b"new")], true);
        let directory = zip.windows(4).position(|w| w == b"PK\x01\x02").unwrap();
        // Keep the local and central CRCs consistent but wrong.
        zip[14] ^= 1;
        zip[directory + 16] ^= 1;
        check_recovery(&zip, true, "can't extract");
        // Correct CRC but both headers claim one byte more than was encoded.
        zip[14] ^= 1;
        zip[directory + 16] ^= 1;
        zip[22] += 1;
        zip[directory + 24] += 1;
        check_recovery(&zip, true, "truncated archive entry");

        let raw = tar(&[("index.html", b"new")]);
        check_recovery(&gzip(&raw[..514]), false, "truncated archive entry");
        check_recovery(&gzip(&raw[..1536]), false, "tar end marker");
        let mut corrupt = gzip(&raw);
        let crc = corrupt.len() - 8;
        corrupt[crc] ^= 1;
        check_recovery(&corrupt, false, "can't extract");

        let mut builder = tar::Builder::new(Vec::new());
        builder
            .append_pax_extensions([("comment", &[b'x'; TAR_HEADER_LIMIT as usize][..])])
            .unwrap();
        let mut oversized = builder.into_inner().unwrap();
        oversized.truncate(oversized.len() - 1024);
        oversized.extend_from_slice(&raw);
        check_recovery(&gzip(&oversized), false, "metadata");
    }

    #[test]
    fn concurrent_publications_leave_one_complete_dashboard() {
        let home = tempfile::tempdir().unwrap();
        let target = home.path().join("panel");
        fs::create_dir(&target).unwrap();
        fs::write(target.join("index.html"), "old").unwrap();
        let start = std::sync::Barrier::new(2);
        let publish = |data: &[u8]| {
            let staging = tempfile::tempdir_in(home.path()).unwrap();
            let source = staging.path().join("content");
            fs::create_dir(&source).unwrap();
            fs::write(source.join("index.html"), data).unwrap();
            fs::write(source.join("app.js"), data).unwrap();
            start.wait();
            replace(&source, &target, staging).unwrap();
        };
        std::thread::scope(|s| {
            s.spawn(|| publish(b"first"));
            s.spawn(|| publish(b"second"));
        });
        let page = fs::read(target.join("index.html")).unwrap();
        assert!(page == b"first" || page == b"second");
        assert_eq!(page, fs::read(target.join("app.js")).unwrap());
        assert_eq!(fs::read_dir(home.path()).unwrap().count(), 1);
    }

    #[test]
    fn failed_publish_restores_previous_dashboard_and_cleans_staging() {
        let home = tempfile::tempdir().unwrap();
        let target = home.path().join("panel");
        fs::create_dir(&target).unwrap();
        fs::write(target.join("index.html"), "old").unwrap();
        let staging = tempfile::tempdir_in(home.path()).unwrap();
        let missing = staging.path().join("missing");
        let error = replace(&missing, &target, staging).unwrap_err();
        assert!(error.starts_with("move UI folder failed"));
        assert_eq!(fs::read(target.join("index.html")).unwrap(), b"old");
        assert_eq!(fs::read_dir(home.path()).unwrap().count(), 1);
        let data = bundle(&[("index.html", b"new")], true);
        install(&data, &target, home.path(), 3, 1).unwrap();
        assert_eq!(fs::read(target.join("index.html")).unwrap(), b"new");
    }
}
