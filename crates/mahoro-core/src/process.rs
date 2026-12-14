//! Process identity and package resolution hooks for embedders.

use std::io;
use std::sync::{Arc, LazyLock, RwLock};

use mahoro_common::metadata::Metadata;

/// Resolves an application package from the connection's metadata.
///
/// The callback can set `Metadata::uid` alongside the returned package name.
/// It runs on a blocking worker and may be called concurrently.
pub type PackageNameResolver = dyn Fn(&mut Metadata) -> io::Result<String> + Send + Sync;

static PACKAGE_NAME_RESOLVER: LazyLock<RwLock<Option<Arc<PackageNameResolver>>>> =
    LazyLock::new(|| {
        #[cfg(all(target_os = "android", not(feature = "android-cmfa")))]
        let resolver: Option<Arc<PackageNameResolver>> = Some(Arc::new(|metadata| {
            mahoro_net::process::android_packages::current()?
                .name(metadata.uid)
                .map(str::to_owned)
                .ok_or_else(|| io::ErrorKind::NotFound.into())
        }));
        #[cfg(not(all(target_os = "android", not(feature = "android-cmfa"))))]
        let resolver = None;
        RwLock::new(resolver)
    });

/// Installs a process-wide package resolver and returns the previous resolver.
///
/// Pass `None` to clear the registration. In-flight calls retain their previous resolver.
/// CMFA uses the callback directly. Other builds call it after native process lookup succeeds.
pub fn set_package_name_resolver(
    resolver: Option<Arc<PackageNameResolver>>,
) -> Option<Arc<PackageNameResolver>> {
    let mut slot = PACKAGE_NAME_RESOLVER
        .write()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    std::mem::replace(&mut *slot, resolver)
}

pub(crate) async fn find_process(metadata: &mut Metadata) {
    if !cfg!(feature = "android-cmfa") {
        let Some(address) = metadata.src_ip else {
            return;
        };
        let network = metadata.network.as_str();
        let port = metadata.src_port;
        let result = tokio::task::spawn_blocking(move || {
            mahoro_net::process::find_process(network, address, port)
        })
        .await;
        let Ok(Ok((uid, path))) = result else {
            return;
        };
        metadata.uid = uid;
        metadata.process_path = path.to_string_lossy().into_owned();
        metadata.process = if cfg!(target_os = "android") {
            metadata.process_path.clone()
        } else {
            path.file_name()
                .map(|name| name.to_string_lossy().into_owned())
                .unwrap_or_default()
        };
    }

    let resolver = PACKAGE_NAME_RESOLVER
        .read()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .clone();
    if let Some(resolver) = resolver {
        let mut updated = metadata.clone();
        let result = tokio::task::spawn_blocking(move || {
            if let Ok(package) = resolver(&mut updated) {
                updated.process = package;
            }
            updated
        })
        .await;
        if let Ok(updated) = result {
            *metadata = updated;
        }
    }
}
