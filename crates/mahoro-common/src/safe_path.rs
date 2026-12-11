//! Resolves configured paths within the application home or `SAFE_PATHS`.

use std::io;
use std::path::{Component, Path, PathBuf};

#[derive(Clone, Debug)]
pub struct SafePath {
    path: PathBuf,
    roots: Vec<PathBuf>,
}

impl SafePath {
    pub fn new(home: &Path, path: &Path) -> Result<Self, String> {
        let path = clean_absolute(&home.join(path)).map_err(|err| err.to_string())?;
        let mut roots = vec![home.to_owned()];
        if let Some(paths) = std::env::var_os("SAFE_PATHS") {
            roots.extend(std::env::split_paths(&paths).filter(|path| !path.as_os_str().is_empty()));
        }
        let checked = Self { path, roots };
        checked.checked_path()?;
        Ok(checked)
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Rechecks the current target so callers can follow replacements of configured files.
    pub fn checked_path(&self) -> Result<PathBuf, String> {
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

/// Resolves an absolute path lexically, without following symbolic links.
pub fn clean_absolute(path: &Path) -> io::Result<PathBuf> {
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
