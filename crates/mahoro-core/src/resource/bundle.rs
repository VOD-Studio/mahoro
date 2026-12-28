//! A rule provider's startup entry in the data directory's 7z bundle.

use std::path::{Path, PathBuf};
use std::time::SystemTime;

use sevenz_rust2::{ArchiveReader, Password};

const BUNDLE_NAME: &str = "BundleMRS.7z";

#[derive(Clone, Debug)]
pub(crate) struct BundleEntry {
    home: PathBuf,
    name: String,
}

impl BundleEntry {
    pub(crate) fn new(home: &Path, name: String) -> Option<Self> {
        (!name.is_empty()).then(|| Self {
            home: home.to_owned(),
            name,
        })
    }

    pub(crate) fn read(&self) -> Result<(Vec<u8>, Option<SystemTime>), String> {
        let path = std::fs::read_dir(&self.home)
            .map_err(|error| format!("open bundle file: {error}"))?
            .filter_map(Result::ok)
            .filter(|entry| {
                entry
                    .file_name()
                    .to_str()
                    .is_some_and(|name| name.eq_ignore_ascii_case(BUNDLE_NAME))
            })
            .filter(|entry| entry.file_type().is_ok_and(|kind| !kind.is_dir()))
            .min_by_key(std::fs::DirEntry::file_name)
            .map_or_else(|| self.home.join(BUNDLE_NAME), |entry| entry.path());
        let mut archive = ArchiveReader::open(path, Password::empty())
            .map_err(|error| format!("open bundle file: {error}"))?;
        // Several providers may load in parallel, and each only needs one entry.
        archive.set_thread_count(1);
        let entry = archive
            .archive()
            .files
            .iter()
            .find(|entry| entry.name() == self.name && !entry.is_directory())
            .ok_or_else(|| format!("{} is missing from {BUNDLE_NAME}", self.name))?;
        super::check_size(entry.size)?;
        let modified = entry
            .has_last_modified_date
            .then(|| entry.last_modified_date().into());
        let bytes = archive
            .read_file(&self.name)
            .map_err(|error| format!("read {} from {BUNDLE_NAME}: {error}", self.name))?;
        Ok((bytes, modified))
    }
}
