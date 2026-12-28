// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Identity, world, network and learned-peer state compatible with ZeroTier's file store.

use crate::{
    Identity, Result,
    config::Config,
    parse_address,
    wire::{Reader, append_socket},
    world::{MOON, World},
};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    io::{self, Read, Write},
    net::SocketAddr,
    path::{Path, PathBuf},
    time::{Duration, SystemTime},
};
use zeroize::Zeroizing;

const SECRET: &str = "identity.secret";
const PUBLIC: &str = "identity.public";
const BACKUP: &str = "identity.secret.saved_after_collision";
pub const MAX_PATHS: usize = 64;
pub const CLEANUP_INTERVAL: Duration = Duration::from_secs(3600);
const EXPIRATION: Duration = Duration::from_secs(30 * 24 * 3600);

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Version {
    pub protocol: u8,
    pub major: u8,
    pub minor: u8,
    pub revision: u16,
}

impl Version {
    pub fn read(input: &mut Reader<'_>) -> Result<Self> {
        Ok(Self {
            protocol: input.u8()?,
            major: input.u8()?,
            minor: input.u8()?,
            revision: input.u16()?,
        })
    }
    pub fn append_local(output: &mut Vec<u8>) {
        output.extend_from_slice(&[crate::PROTOCOL_VERSION, crate::VERSION.0, crate::VERSION.1]);
        output.extend_from_slice(&crate::VERSION.2.to_be_bytes());
    }
}

pub struct CachedPeer {
    pub identity: Identity,
    pub version: Version,
    pub endpoints: Vec<SocketAddr>,
}

impl CachedPeer {
    pub fn encode(
        identity: &Identity,
        version: Version,
        paths: impl IntoIterator<Item = SocketAddr>,
    ) -> Vec<u8> {
        let mut output = vec![2];
        identity.append_binary(&mut output, false);
        let paths: BTreeSet<_> = paths.into_iter().collect();
        for field in [
            version.protocol.into(),
            version.major.into(),
            version.minor.into(),
            version.revision,
            paths.len().min(MAX_PATHS) as u16,
        ] {
            output.extend_from_slice(&field.to_be_bytes());
        }
        for path in paths.into_iter().take(MAX_PATHS) {
            append_socket(&mut output, Some(path));
        }
        output
    }
    pub fn parse(address: u64, data: &[u8]) -> Option<Self> {
        let mut input = Reader::new(data);
        if input.u8().ok()? != 2 {
            return None;
        }
        let identity = input.identity().ok()?;
        if identity.address != address || identity.has_private() {
            return None;
        }
        identity.validate().ok()?;
        let version = Version {
            protocol: input.u16().ok()?.try_into().ok()?,
            major: input.u16().ok()?.try_into().ok()?,
            minor: input.u16().ok()?.try_into().ok()?,
            revision: input.u16().ok()?,
        };
        let count = usize::from(input.u16().ok()?);
        if count > MAX_PATHS {
            return None;
        }
        let mut endpoints = Vec::with_capacity(count);
        for _ in 0..count {
            // Older caches also contain MACs and opaque endpoint strings.
            match input.rest().first() {
                Some(1 | 2) => {
                    if input.take(7).is_err() {
                        break;
                    }
                }
                Some(3) => {
                    if input.take(1).and_then(|_| input.sized()).is_err() {
                        break;
                    }
                }
                _ => match input.socket() {
                    Ok(Some(endpoint)) if !endpoints.contains(&endpoint) => {
                        endpoints.push(endpoint)
                    }
                    Ok(_) => {}
                    Err(_) => break,
                },
            }
        }
        Some(Self {
            identity,
            version,
            endpoints,
        })
    }
}

#[derive(Default)]
pub struct Store {
    directory: Option<PathBuf>,
    memory: BTreeMap<String, Zeroizing<Vec<u8>>>,
    loaded_address: Option<u64>,
}

fn private_dir(path: &Path) -> io::Result<()> {
    let mut builder = fs::DirBuilder::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(0o700);
    }
    builder.recursive(true).create(path)
}

fn world_name(id: Option<u64>) -> String {
    id.map_or_else(|| "planet".into(), |id| format!("moons.d/{id:016x}.moon"))
}
fn network_name(id: u64) -> String {
    format!("networks.d/{id:016x}.conf")
}
fn peer_name(id: u64) -> String {
    format!("peers.d/{id:010x}.peer")
}

impl Store {
    pub fn file(directory: PathBuf) -> Result<Self> {
        private_dir(&directory).map_err(|e| e.to_string())?;
        Ok(Self {
            directory: Some(directory),
            ..Self::default()
        })
    }
    fn get(&self, name: &str) -> Option<Zeroizing<Vec<u8>>> {
        match &self.directory {
            Some(root) => fs::read(root.join(name)).ok().map(Zeroizing::new),
            None => self.memory.get(name).cloned(),
        }
    }
    fn put(&mut self, name: &str, data: &[u8]) -> io::Result<()> {
        let Some(root) = &self.directory else {
            self.memory
                .insert(name.into(), Zeroizing::new(data.to_vec()));
            return Ok(());
        };
        let path = root.join(name);
        let parent = path.parent().ok_or(io::ErrorKind::InvalidInput)?;
        private_dir(parent)?;
        let mut staged = tempfile::NamedTempFile::new_in(parent)?;
        staged.write_all(data)?;
        // Learned peers are disposable hints, not part of identity durability.
        if matches!(name, SECRET | PUBLIC) {
            staged.as_file().sync_all()?;
        }
        staged.persist(path).map_err(|e| e.error)?;
        Ok(())
    }
    fn remove(&mut self, name: &str) -> io::Result<()> {
        if let Some(root) = &self.directory {
            if let Err(e) = fs::remove_file(root.join(name))
                && e.kind() != io::ErrorKind::NotFound
            {
                return Err(e);
            }
        } else {
            self.memory.remove(name);
        }
        Ok(())
    }
    // Independent instances can overlap during a reload. Lock a stable name,
    // not a file that will be renamed during publication.
    fn identity_lock(&self) -> Result<Option<fs::File>> {
        let Some(root) = &self.directory else {
            return Ok(None);
        };
        let lock = fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(false)
            .open(root.join("identity.lock"))
            .map_err(|e| format!("open identity lock: {e}"))?;
        lock.try_lock().map_err(|e| format!("lock identity: {e}"))?;
        Ok(Some(lock))
    }

    fn identity_file(&self, name: &str) -> Result<Option<Zeroizing<Vec<u8>>>> {
        let Some(root) = &self.directory else {
            return Ok(self.memory.get(name).cloned());
        };
        let path = root.join(name);
        match path.symlink_metadata() {
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(format!("stat {name}: {e}")),
            Ok(meta) if !meta.is_file() => return Err(format!("{name} is not a regular file")),
            Ok(_) => {}
        }
        let mut data = Zeroizing::new(Vec::new());
        fs::File::open(path)
            .and_then(|file| file.take(1025).read_to_end(&mut data))
            .map_err(|e| format!("read {name}: {e}"))?;
        if data.len() > 1024 {
            return Err(format!("{name} exceeds 1024 bytes"));
        }
        Ok(Some(data))
    }

    fn stored_identity(&self) -> Result<Option<Identity>> {
        let Some(data) = self.identity_file(SECRET)? else {
            return Ok(None);
        };
        let id =
            Identity::parse(std::str::from_utf8(&data).map_err(|_| "invalid ZeroTier identity")?)?;
        if !id.has_private() {
            return Err("ZeroTier identity has no private key".into());
        }
        Ok(Some(id))
    }

    pub fn identity(&mut self) -> Result<Identity> {
        let _lock = self.identity_lock()?;
        let id = if let Some(id) = self.stored_identity()? {
            id.validate()?;
            id
        } else {
            let id = Identity::generate()?;
            self.put(SECRET, id.secret_string()?.as_bytes())
                .map_err(|e| format!("save {SECRET}: {e}"))?;
            id
        };
        // The public file can always be regenerated after an interrupted write.
        let public = id.public_string();
        if self
            .identity_file(PUBLIC)?
            .as_ref()
            .is_none_or(|v| v.as_slice() != public.as_bytes())
        {
            self.put(PUBLIC, public.as_bytes())
                .map_err(|e| format!("save {PUBLIC}: {e}"))?;
        }
        self.loaded_address = Some(id.address);
        Ok(id)
    }

    pub fn rotate_identity(&mut self) -> Result<()> {
        let _lock = self.identity_lock()?;
        let Some(current) = self.stored_identity()? else {
            return Ok(());
        };
        if self
            .loaded_address
            .is_some_and(|address| address != current.address)
        {
            return Err("ZeroTier identity changed before rotation".into());
        }
        // Never unlink the only copy after a failed backup.
        if let Some(root) = &self.directory {
            fs::rename(root.join(SECRET), root.join(BACKUP))
                .map_err(|e| format!("save collided identity: {e}"))?;
        } else if let Some(secret) = self.memory.remove(SECRET) {
            self.memory.insert(BACKUP.into(), secret);
        }
        self.loaded_address = None;
        self.remove(PUBLIC)
            .map_err(|e| format!("remove collided public identity: {e}"))
    }

    pub fn world(&self, moon: Option<u64>) -> Option<World> {
        let data = self.get(&world_name(moon))?;
        let (world, consumed) = World::parse(&data).ok()?;
        if consumed != data.len()
            || moon.is_some_and(|id| world.id != id)
            || moon.is_some() != (world.kind == MOON)
        {
            return None;
        }
        world.validate_roots().ok()?;
        Some(world)
    }
    pub fn save_world(&mut self, world: &World) -> Result<()> {
        self.put(
            &world_name((world.kind == MOON).then_some(world.id)),
            &world.serialize(false)?,
        )
        .map_err(|e| e.to_string())
    }
    pub fn config(&self, id: u64, address: u64) -> Option<Config> {
        Config::parse(&self.get(&network_name(id))?)
            .ok()
            .filter(|cfg| cfg.for_node(id, address))
    }
    pub fn save_config(&mut self, id: u64, bytes: &[u8]) -> io::Result<()> {
        self.put(&network_name(id), bytes)
    }
    pub fn peer(&self, address: u64) -> Option<CachedPeer> {
        CachedPeer::parse(address, &self.get(&peer_name(address))?)
    }
    pub fn save_peer(
        &mut self,
        identity: &Identity,
        version: Version,
        paths: impl IntoIterator<Item = SocketAddr>,
    ) -> io::Result<()> {
        self.put(
            &peer_name(identity.address),
            &CachedPeer::encode(identity, version, paths),
        )
    }
    pub fn clean_peers(&self, now: SystemTime) -> io::Result<()> {
        let Some(root) = &self.directory else {
            return Ok(());
        };
        let files = match fs::read_dir(root.join("peers.d")) {
            Ok(files) => files,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
            Err(e) => return Err(e),
        };
        for entry in files.flatten() {
            let Ok(name) = entry.file_name().into_string() else {
                continue;
            };
            let Some(raw) = name.strip_suffix(".peer") else {
                continue;
            };
            let Ok(address) = parse_address(raw) else {
                continue;
            };
            if peer_name(address) != format!("peers.d/{name}") || !entry.file_type()?.is_file() {
                continue;
            }
            if now
                .duration_since(entry.metadata()?.modified()?)
                .is_ok_and(|age| age > EXPIRATION)
                && let Err(e) = fs::remove_file(entry.path())
                && e.kind() != io::ErrorKind::NotFound
            {
                return Err(e);
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn identity_read_errors_are_not_first_run_and_failed_rotation_is_recoverable() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path();
        let mut store = Store::file(path.to_owned()).unwrap();
        fs::write(path.join(SECRET), b"").unwrap();
        assert!(store.identity().is_err());
        assert_eq!(fs::read(path.join(SECRET)).unwrap(), b"");
        fs::remove_file(path.join(SECRET)).unwrap();
        fs::create_dir(path.join(SECRET)).unwrap();
        assert!(store.identity().is_err());
        fs::remove_dir(path.join(SECRET)).unwrap();

        fs::create_dir(path.join(PUBLIC)).unwrap();
        assert!(store.identity().is_err());
        let secret = fs::read(path.join(SECRET)).unwrap();
        fs::remove_dir(path.join(PUBLIC)).unwrap();
        let id = store.identity().unwrap();
        assert_eq!(id.secret_string().unwrap().as_bytes(), secret);
        let lease = store.identity_lock().unwrap();
        let mut other = Store::file(path.to_owned()).unwrap();
        assert!(other.rotate_identity().is_err());
        drop(lease);
        fs::create_dir(path.join(BACKUP)).unwrap();
        assert!(store.rotate_identity().is_err());
        assert_eq!(fs::read(path.join(SECRET)).unwrap(), secret);
        assert_eq!(
            fs::read(path.join(PUBLIC)).unwrap(),
            id.public_string().as_bytes()
        );
        fs::remove_dir(path.join(BACKUP)).unwrap();
        store.rotate_identity().unwrap();
        assert_eq!(fs::read(path.join(BACKUP)).unwrap(), secret);
    }

    #[test]
    fn state_round_trip_rotation_and_expiration_preserve_unrelated_objects() {
        let directory = std::env::temp_dir().join(format!(
            "mahoro-zerotier-test-{:x}",
            getrandom::u64().unwrap()
        ));
        let mut store = Store::file(directory.clone()).unwrap();
        let identity = store.identity().unwrap();
        store.put(PUBLIC, b"bad").unwrap();
        assert_eq!(
            store.identity().unwrap().public_string(),
            identity.public_string()
        );
        assert_eq!(
            store.get(PUBLIC).unwrap().as_slice(),
            identity.public_string().as_bytes()
        );
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                fs::metadata(&directory).unwrap().permissions().mode() & 0o777,
                0o700
            );
            assert_eq!(
                fs::metadata(directory.join(SECRET))
                    .unwrap()
                    .permissions()
                    .mode()
                    & 0o777,
                0o600
            );
        }
        let path = "127.0.0.1:90".parse().unwrap();
        store
            .save_peer(&identity, Version::default(), [path, path])
            .unwrap();
        let peer = store.peer(identity.address).unwrap();
        assert!(!peer.identity.has_private());
        assert_eq!(peer.endpoints, [path]);
        store.put("peers.d/0000000000.peer", b"reserved").unwrap();
        store.put("peers.d/custom", b"custom").unwrap();
        store
            .clean_peers(SystemTime::now() + EXPIRATION + Duration::from_secs(5))
            .unwrap();
        assert!(store.peer(identity.address).is_none());
        assert!(store.get("peers.d/0000000000.peer").is_some());
        assert!(store.get("peers.d/custom").is_some());
        store.rotate_identity().unwrap();
        assert!(store.get(PUBLIC).is_none() && store.get(SECRET).is_none());
        assert!(
            store.get(BACKUP).unwrap().as_slice() == identity.secret_string().unwrap().as_bytes()
        );
        fs::remove_dir_all(&directory).unwrap();
    }
}
