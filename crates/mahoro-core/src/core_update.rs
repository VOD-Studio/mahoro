//! Download and install a Mahoro daemon release.

use std::fs;
use std::io::{self, Cursor, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use flate2::bufread::GzDecoder;
use tempfile::NamedTempFile;
use url::Url;

use crate::resource::http::download_core_release_file;
use crate::tunnel::Tunnel;

const VERSION_LIMIT: u64 = 4096;
const PACKAGE_LIMIT: u64 = 32 * 1024 * 1024;
const EXECUTABLE_LIMIT: u64 = 128 * 1024 * 1024;
const RELEASE_ENTRIES: usize = 128;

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
        tokio::task::spawn_blocking(move || {
            replace(
                &executable,
                permissions,
                &package,
                &asset_base,
                EXECUTABLE_LIMIT,
            )
        })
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
    executable: &Path,
    permissions: fs::Permissions,
    package: &[u8],
    asset_base: &str,
    limit: u64,
) -> Result<(), String> {
    let parent = executable
        .parent()
        .ok_or("executable has no parent directory")?;
    let mut staged = NamedTempFile::new_in(parent).map_err(|error| format!("staging: {error}"))?;
    unpack(package, staged.as_file_mut(), asset_base, limit)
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
    // A detached blocking worker can outlive its caller's async update guard.
    static COMMIT: parking_lot::Mutex<()> = parking_lot::Mutex::new(());
    let _commit = COMMIT.lock();
    install_staged(staged, executable, &backup)
}

pub(super) fn invalid(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

// ZipArchive allocates the central directory before returning its entry count.
// Check the single-disk footer first, including ZIP64's wider counts and offsets.
pub(super) fn open_zip(data: &[u8], entries: usize) -> io::Result<zip::ZipArchive<Cursor<&[u8]>>> {
    let bad = || invalid("invalid ZIP central directory");
    let start = data.len().saturating_sub(22 + u16::MAX as usize);
    let end = start
        + data[start..]
            .windows(4)
            .rposition(|w| w == b"PK\x05\x06")
            .ok_or_else(bad)?;
    let (footer, comment) = data[end..].split_first_chunk::<22>().ok_or_else(bad)?;
    if footer[4..8] != [0; 4]
        || footer[8..10] != footer[10..12]
        || usize::from(u16::from_le_bytes([footer[20], footer[21]])) != comment.len()
    {
        return Err(bad());
    }
    let count = u16::from_le_bytes([footer[10], footer[11]]);
    let size = u32::from_le_bytes(footer[12..16].try_into().unwrap());
    let offset = u32::from_le_bytes(footer[16..20].try_into().unwrap());
    let (count, size, offset, directory_end) =
        if count == u16::MAX || size == u32::MAX || offset == u32::MAX {
            let (before, locator) = data[..end].split_last_chunk::<20>().ok_or_else(bad)?;
            let pos = u64::from_le_bytes(locator[8..16].try_into().unwrap());
            let record = before
                .get(usize::try_from(pos).map_err(|_| bad())?..)
                .and_then(|bytes| bytes.first_chunk::<56>())
                .ok_or_else(bad)?;
            if !locator.starts_with(b"PK\x06\x07\0\0\0\0")
                || locator[16..] != 1u32.to_le_bytes()
                || !record.starts_with(b"PK\x06\x06")
                || record[16..24] != [0; 8]
                || record[24..32] != record[32..40]
                || u64::from_le_bytes(record[4..12].try_into().unwrap())
                    != before.len() as u64 - pos - 12
            {
                return Err(bad());
            }
            (
                u64::from_le_bytes(record[32..40].try_into().unwrap()),
                u64::from_le_bytes(record[40..48].try_into().unwrap()),
                u64::from_le_bytes(record[48..56].try_into().unwrap()),
                pos,
            )
        } else {
            (
                u64::from(count),
                u64::from(size),
                u64::from(offset),
                end as u64,
            )
        };
    if count > entries as u64 {
        return Err(invalid("too many archive entries"));
    }
    if count == 0
        || size < count * 46
        || offset.checked_add(size) != Some(directory_end)
        || !data[offset as usize..].starts_with(b"PK\x01\x02")
    {
        return Err(bad());
    }
    if end as u64 - offset > 4 * 1024 * 1024 {
        return Err(invalid("ZIP directory exceeds metadata limit"));
    }
    let mut archive = zip::ZipArchive::new(Cursor::new(data))?;
    archive.validate_header_consistency()?;
    Ok(archive)
}

// Preserve concatenated gzip streams without permitting millions of empty members.
pub(super) struct Gzip<'a> {
    member: GzDecoder<&'a [u8]>,
    members: usize,
}

impl<'a> Gzip<'a> {
    pub(super) fn new(data: &'a [u8]) -> Self {
        Self {
            member: GzDecoder::new(data),
            members: 1,
        }
    }
}

impl Read for Gzip<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        loop {
            let n = self.member.read(buf)?;
            let rest = *self.member.get_ref();
            if n != 0 || buf.is_empty() || rest.is_empty() {
                return Ok(n);
            }
            if self.members == 128 {
                return Err(invalid("too many gzip members"));
            }
            self.members += 1;
            self.member = GzDecoder::new(rest);
        }
    }
}

// Never write beyond the budget. Probe EOF even at the exact limit, so the
// decoder must verify the checksum/trailer and cannot silently truncate output.
pub(super) fn copy_expanded(
    input: &mut impl Read,
    output: &mut impl Write,
    remaining: &mut u64,
    expected: Option<u64>,
) -> io::Result<()> {
    let limit = expected.unwrap_or(*remaining);
    if limit > *remaining {
        return Err(invalid("expanded archive exceeds size limit"));
    }
    let written = io::copy(&mut input.take(limit), output)?;
    if input.read(&mut [0])? != 0 {
        return Err(invalid("expanded archive exceeds size limit"));
    }
    if expected.is_some_and(|size| written != size) {
        return Err(invalid("truncated archive entry"));
    }
    *remaining -= written;
    Ok(())
}

fn unpack(
    package: &[u8],
    destination: &mut fs::File,
    asset_base: &str,
    mut limit: u64,
) -> io::Result<()> {
    if cfg!(windows) {
        let mut archive = open_zip(package, RELEASE_ENTRIES)?;
        let filename = format!("{asset_base}.exe");
        let mut entry = archive.by_name(&filename)?;
        if entry.is_dir() || entry.is_symlink() {
            return Err(invalid("invalid executable archive entry"));
        }
        let size = entry.size();
        copy_expanded(&mut entry, destination, &mut limit, Some(size))?;
    } else {
        copy_expanded(&mut Gzip::new(package), destination, &mut limit, None)?;
    }
    destination.rewind()?;
    // A magic prefix alone is not even a complete executable header.
    let mut header = [0; 64];
    destination.read_exact(&mut header)?;
    let valid = if cfg!(windows) {
        valid_pe(destination, &header)?
    } else if cfg!(target_os = "macos") {
        matches!(
            u32::from_be_bytes(header[..4].try_into().unwrap()),
            0xfeedface | 0xcefaedfe | 0xfeedfacf | 0xcffaedfe | 0xcafebabe | 0xcafebabf
        )
    } else {
        valid_elf(destination, &header)?
    };
    if !valid {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "release file is not an executable",
        ));
    }
    Ok(())
}

// An intact archive can still package a truncated binary. Check the native
// executable's file-backed ranges before changing either installed copy.
fn valid_elf(file: &mut fs::File, header: &[u8; 64]) -> io::Result<bool> {
    let wide = cfg!(target_pointer_width = "64");
    let class = if wide { 2 } else { 1 };
    let endian = if cfg!(target_endian = "little") { 1 } else { 2 };
    let half = |i| u16::from_ne_bytes([header[i], header[i + 1]]);
    if !header.starts_with(b"\x7fELF")
        || header[4..7] != [class, endian, 1]
        || !matches!(half(16), 2 | 3)
    {
        return Ok(false);
    }
    let word = |data: &[u8], i| {
        if wide {
            u64::from_ne_bytes(data[i..i + 8].try_into().unwrap())
        } else {
            u64::from(u32::from_ne_bytes(data[i..i + 4].try_into().unwrap()))
        }
    };
    let (offset, fields, size) = if wide { (32, 54, 56) } else { (28, 42, 32) };
    let count = half(fields + 2);
    if half(fields) != size || !(1..=1024).contains(&count) {
        return Ok(false);
    }
    let len = file.metadata()?.len();
    let sections = word(header, if wide { 40 } else { 32 });
    let section_bytes = u64::from(half(fields + 4)) * u64::from(half(fields + 6));
    if sections.saturating_add(section_bytes) > len {
        return Ok(false);
    }
    file.seek(SeekFrom::Start(word(header, offset)))?;
    let mut executable = false;
    let mut ph = [0; 56];
    for _ in 0..count {
        file.read_exact(&mut ph[..usize::from(size)])?;
        if u32::from_ne_bytes(ph[..4].try_into().unwrap()) != 1 {
            continue; // not PT_LOAD
        }
        let start = word(&ph, if wide { 8 } else { 4 });
        let bytes = word(&ph, if wide { 32 } else { 16 });
        if start.saturating_add(bytes) > len {
            return Ok(false);
        }
        let flags = if wide { 4 } else { 24 };
        executable |=
            bytes != 0 && u32::from_ne_bytes(ph[flags..flags + 4].try_into().unwrap()) & 1 != 0;
    }
    Ok(executable)
}

fn valid_pe(file: &mut fs::File, header: &[u8; 64]) -> io::Result<bool> {
    let offset = u64::from(u32::from_le_bytes(header[60..].try_into().unwrap()));
    if !header.starts_with(b"MZ") || offset < 64 {
        return Ok(false);
    }
    file.seek(SeekFrom::Start(offset))?;
    let mut coff = [0; 24];
    file.read_exact(&mut coff)?;
    let sections = u16::from_le_bytes([coff[6], coff[7]]);
    let optional = u16::from_le_bytes([coff[20], coff[21]]);
    if !coff.starts_with(b"PE\0\0") || !(1..=96).contains(&sections) || optional < 96 {
        return Ok(false);
    }
    file.seek(SeekFrom::Current(i64::from(optional)))?;
    let len = file.metadata()?.len();
    let mut executable = false;
    for _ in 0..sections {
        let mut section = [0; 40];
        file.read_exact(&mut section)?;
        let size = u32::from_le_bytes(section[16..20].try_into().unwrap());
        let start = u32::from_le_bytes(section[20..24].try_into().unwrap());
        if u64::from(start) + u64::from(size) > len {
            return Ok(false);
        }
        executable |= size != 0 && section[39] & 0x20 != 0;
    }
    Ok(executable)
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

#[cfg(test)]
mod tests {
    use super::*;
    use flate2::{Compression, write::GzEncoder};

    fn gzip(payload: &[u8]) -> Vec<u8> {
        let mut encoder = GzEncoder::new(Vec::new(), Compression::fast());
        encoder.write_all(payload).unwrap();
        encoder.finish().unwrap()
    }

    #[test]
    fn gzip_members_share_one_output_budget_and_check_eof() {
        let mut package = gzip(b"abc");
        package.extend(gzip(b"de"));
        let mut output = Vec::new();
        let mut limit = 4;
        let error =
            copy_expanded(&mut Gzip::new(&package), &mut output, &mut limit, None).unwrap_err();
        assert!(error.to_string().contains("size limit"));
        assert_eq!(output, b"abcd");

        output.clear();
        limit = 5;
        copy_expanded(&mut Gzip::new(&package), &mut output, &mut limit, None).unwrap();
        assert_eq!(output, b"abcde");
        package.extend(gzip(b"").repeat(127));
        let mut limit = 5;
        let error =
            copy_expanded(&mut Gzip::new(&package), &mut io::sink(), &mut limit, None).unwrap_err();
        assert!(error.to_string().contains("gzip members"));
    }

    #[test]
    #[cfg(not(target_os = "macos"))]
    fn rejected_release_keeps_executable_and_backup_then_recovers() {
        let dir = tempfile::tempdir().unwrap();
        let executable = dir.path().join("mahoro");
        fs::write(&executable, b"old").unwrap();
        let backups = dir.path().join("meta-backup");
        fs::create_dir(&backups).unwrap();
        let backup = backups.join("mahoro");
        fs::write(&backup, b"older").unwrap();

        // One executable segment ending at the last byte of this fixture.
        let mut header = [0; 256];
        if cfg!(windows) {
            header[..2].copy_from_slice(b"MZ");
            header[60] = 64;
            header[64..68].copy_from_slice(b"PE\0\0");
            header[70] = 1;
            header[84] = 96;
            header[184 + 16] = 32;
            header[184 + 20] = 224;
            header[184 + 39] = 0x20;
        } else {
            let wide = cfg!(target_pointer_width = "64");
            header[..4].copy_from_slice(b"\x7fELF");
            header[4] = if wide { 2 } else { 1 };
            header[5] = if cfg!(target_endian = "little") { 1 } else { 2 };
            header[6] = 1;
            header[16..18].copy_from_slice(&2u16.to_ne_bytes());
            header[64..68].copy_from_slice(&1u32.to_ne_bytes());
            if wide {
                header[32..40].copy_from_slice(&64u64.to_ne_bytes());
                header[54..56].copy_from_slice(&56u16.to_ne_bytes());
                header[56..58].copy_from_slice(&1u16.to_ne_bytes());
                header[68..72].copy_from_slice(&5u32.to_ne_bytes());
                header[96..104].copy_from_slice(&256u64.to_ne_bytes());
            } else {
                header[28..32].copy_from_slice(&64u32.to_ne_bytes());
                header[42..44].copy_from_slice(&32u16.to_ne_bytes());
                header[44..46].copy_from_slice(&1u16.to_ne_bytes());
                header[80..84].copy_from_slice(&256u32.to_ne_bytes());
                header[88..92].copy_from_slice(&5u32.to_ne_bytes());
            }
        }
        let package = |payload: &[u8]| {
            if !cfg!(windows) {
                return gzip(payload);
            }
            let mut writer = zip::ZipWriter::new(Cursor::new(Vec::new()));
            writer
                .start_file("test.exe", zip::write::SimpleFileOptions::default())
                .unwrap();
            writer.write_all(payload).unwrap();
            writer.finish().unwrap().into_inner()
        };
        let install = |payload: &[u8]| {
            let permissions = executable.metadata().unwrap().permissions();
            replace(&executable, permissions, payload, "test", 256)
        };
        let valid = package(&header);
        let mut oversized = header.to_vec();
        oversized.push(1);
        for bad in [
            package(&[]),
            package(&header[..4]),
            package(&header[..255]),
            package(&oversized),
            valid[..valid.len() - 1].to_vec(),
        ] {
            let error = install(&bad).unwrap_err();
            assert!(error.starts_with("unpacking:"), "{error}");
            assert_eq!(fs::read(&executable).unwrap(), b"old");
            assert_eq!(fs::read(&backup).unwrap(), b"older");
            assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 2);
        }
        install(&valid).unwrap();
        assert_eq!(fs::read(&executable).unwrap(), header);
        assert_eq!(fs::read(&backup).unwrap(), b"old");
        assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 2);
    }
}
