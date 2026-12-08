//! Files used by configured providers and their local caches.

pub(crate) mod http;

use std::io::{self, Write};
use std::path::{Component, Path, PathBuf};

#[derive(Clone, Debug)]
pub(crate) struct ResourceFile {
    path: PathBuf,
    roots: Vec<PathBuf>,
}

impl ResourceFile {
    pub(crate) fn new(home: &Path, path: &Path) -> Result<Self, String> {
        let path = clean_absolute(&home.join(path)).map_err(|err| err.to_string())?;
        let mut roots = vec![home.to_owned()];
        if let Some(paths) = std::env::var_os("SAFE_PATHS") {
            roots.extend(std::env::split_paths(&paths).filter(|path| !path.as_os_str().is_empty()));
        }
        let checked = Self { path, roots };
        checked.checked_path()?;
        Ok(checked)
    }

    pub(crate) fn path(&self) -> &Path {
        &self.path
    }

    pub(crate) fn write(&self, bytes: &[u8]) -> Result<(), String> {
        let path = self.checked_path()?;
        let parent = path
            .parent()
            .ok_or("provider path has no parent directory")?;
        std::fs::create_dir_all(parent).map_err(|error| error.to_string())?;
        let mut temporary =
            tempfile::NamedTempFile::new_in(parent).map_err(|error| error.to_string())?;
        temporary
            .write_all(bytes)
            .and_then(|()| temporary.as_file().sync_all())
            .map_err(|error| error.to_string())?;
        temporary
            .persist(&path)
            .map_err(|error| error.error.to_string())?;
        Ok(())
    }

    pub(crate) fn touch(&self) {
        if let Ok(path) = self.checked_path()
            && let Ok(file) = std::fs::File::open(path)
        {
            let _ = file.set_modified(std::time::SystemTime::now());
        }
    }

    pub(crate) fn checked_path(&self) -> Result<PathBuf, String> {
        let resolved = resolve_existing_ancestor(&self.path).map_err(|err| err.to_string())?;
        if std::env::var("SKIP_SAFE_PATH_CHECK")
            .is_ok_and(|value| matches!(value.as_str(), "true" | "1" | "t" | "T" | "TRUE" | "True"))
            || self.roots.iter().any(|root| {
                clean_absolute(root)
                    .and_then(|root| resolve_existing_ancestor(&root))
                    .is_ok_and(|root| resolved.starts_with(root))
            })
        {
            return Ok(resolved);
        }
        let roots = self
            .roots
            .iter()
            .map(|path| path.display().to_string())
            .collect::<Vec<_>>()
            .join(" ");
        Err(format!(
            "path is not subpath of home directory or SAFE_PATHS: {} \n allowed paths: [{roots}]",
            self.path.display()
        ))
    }
}

fn clean_absolute(path: &Path) -> io::Result<PathBuf> {
    let mut result = PathBuf::new();
    for component in std::path::absolute(path)?.components() {
        match component {
            Component::CurDir => {}
            Component::ParentDir => {
                result.pop();
            }
            other => result.push(other),
        }
    }
    Ok(result)
}

fn resolve_existing_ancestor(path: &Path) -> io::Result<PathBuf> {
    match path.canonicalize() {
        Ok(resolved) => Ok(resolved),
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            if path
                .symlink_metadata()
                .is_ok_and(|metadata| metadata.is_symlink())
            {
                return Err(error);
            }
            let Some(parent) = path.parent() else {
                return Err(error);
            };
            let Some(name) = path.file_name() else {
                return Err(error);
            };
            Ok(resolve_existing_ancestor(parent)?.join(name))
        }
        Err(error) => Err(error),
    }
}
