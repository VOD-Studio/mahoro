//! Package and shared-user IDs used by rooted Android daemons.

use std::collections::HashMap;
use std::fs;
use std::io;
use std::os::unix::fs::MetadataExt;
use std::path::Path;
use std::sync::{Arc, Mutex};

/// Number of Linux UIDs assigned to each Android user.
pub const USER_RANGE: u32 = 100_000;

/// A consistent view of Android's package database.
#[derive(Default)]
pub struct Packages {
    ids: HashMap<String, u32>,
    names: HashMap<u32, String>,
    shared_ids: HashMap<String, u32>,
    shared_names: HashMap<u32, String>,
}

impl Packages {
    /// Resolve a package or shared-user name to its per-user application ID.
    pub fn id(&self, name: &str) -> Option<u32> {
        self.shared_ids
            .get(name)
            .or_else(|| self.ids.get(name))
            .copied()
    }

    /// Shared users take precedence over individual APKs using the same UID.
    pub fn name(&self, uid: u32) -> Option<&str> {
        let id = uid % USER_RANGE;
        self.shared_names
            .get(&id)
            .or_else(|| self.names.get(&id))
            .map(String::as_str)
    }

    fn insert(&mut self, shared: bool, name: &str, id: u32) {
        if id == 0 && name.is_empty() {
            return;
        }
        if shared {
            self.shared_ids.insert(name.to_owned(), id);
            self.shared_names.insert(id, name.to_owned());
        } else {
            self.ids.insert(name.to_owned(), id);
            self.names.entry(id).or_insert_with(|| name.to_owned());
        }
    }

    fn parse(data: &[u8]) -> io::Result<Self> {
        let mut packages = Self::default();
        if let Some(content) = data.strip_prefix(b"ABX\0") {
            BinaryXml {
                content,
                strings: Vec::new(),
            }
            .decode(&mut packages)?;
        } else {
            let xml = std::str::from_utf8(data).map_err(invalid)?;
            let document = roxmltree::Document::parse(xml).map_err(invalid)?;
            for element in document.descendants().filter(|node| node.is_element()) {
                let shared = match element.tag_name().name() {
                    "package" => false,
                    "shared-user" => true,
                    _ => continue,
                };
                let mut id = 0;
                for attr in element.attributes() {
                    if attr.name() == "userId" || (!shared && attr.name() == "sharedUserId") {
                        id = attr.value().parse().map_err(invalid)?;
                    }
                }
                packages.insert(shared, element.attribute("name").unwrap_or_default(), id);
            }
        }
        Ok(packages)
    }
}

fn invalid(error: impl std::fmt::Display) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, error.to_string())
}

struct Cached {
    stamp: (u64, u64, i64, i64),
    packages: Arc<Packages>,
}

/// Read Android's package database on a blocking worker. Detect in-place writes
/// and atomic replacements. Keep the last good snapshot during partial writes.
pub fn current() -> io::Result<Arc<Packages>> {
    static CACHE: Mutex<Option<Cached>> = Mutex::new(None);
    snapshot(&CACHE, Path::new("/data/system/packages.xml"))
}

fn snapshot(cache: &Mutex<Option<Cached>>, path: &Path) -> io::Result<Arc<Packages>> {
    let mut cached = cache
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let mut update = || -> io::Result<Arc<Packages>> {
        let metadata = fs::metadata(path)?;
        let stamp = (
            metadata.ino(),
            metadata.len(),
            metadata.mtime(),
            metadata.mtime_nsec(),
        );
        if let Some(existing) = &*cached
            && stamp == existing.stamp
        {
            return Ok(existing.packages.clone());
        }
        let packages = Arc::new(Packages::parse(&fs::read(path)?)?);
        *cached = Some(Cached {
            stamp,
            packages: packages.clone(),
        });
        Ok(packages)
    };
    update().or_else(|error| cached.as_ref().map(|old| old.packages.clone()).ok_or(error))
}

// Android Binary XML version zero. The string table is document-wide, so
// skipping an irrelevant tag must still register its interned attribute values.
struct BinaryXml<'a> {
    content: &'a [u8],
    strings: Vec<&'a [u8]>,
}

enum Value<'a> {
    String(&'a [u8]),
    Number(i64),
    Other,
}

impl<'a> BinaryXml<'a> {
    fn take<const N: usize>(&mut self) -> io::Result<[u8; N]> {
        let (value, rest) = self
            .content
            .split_first_chunk()
            .ok_or(io::ErrorKind::UnexpectedEof)?;
        self.content = rest;
        Ok(*value)
    }

    fn bytes(&mut self) -> io::Result<&'a [u8]> {
        let length = usize::from(u16::from_be_bytes(self.take()?));
        let (value, rest) = self
            .content
            .split_at_checked(length)
            .ok_or(io::ErrorKind::UnexpectedEof)?;
        self.content = rest;
        Ok(value)
    }

    fn interned(&mut self) -> io::Result<&'a [u8]> {
        let index = u16::from_be_bytes(self.take()?);
        if index != u16::MAX {
            return self
                .strings
                .get(usize::from(index))
                .copied()
                .ok_or_else(|| invalid("unknown ABX string reference"));
        }
        let value = self.bytes()?;
        if self.strings.len() < usize::from(u16::MAX) {
            self.strings.push(value);
        }
        Ok(value)
    }

    fn value(&mut self, kind: u8) -> io::Result<Value<'a>> {
        match kind {
            0x20 => Ok(Value::String(self.bytes()?)),
            0x30 => Ok(Value::String(self.interned()?)),
            0x60 => Ok(Value::Number(i32::from_be_bytes(self.take()?).into())),
            0x80 => Ok(Value::Number(i64::from_be_bytes(self.take()?))),
            0x10 | 0xc0 | 0xd0 => Ok(Value::Other),
            0x40 | 0x50 => {
                self.bytes()?;
                Ok(Value::Other)
            }
            0x70 | 0xa0 => {
                self.take::<4>()?;
                Ok(Value::Other)
            }
            0x90 | 0xb0 => {
                self.take::<8>()?;
                Ok(Value::Other)
            }
            _ => Err(invalid("unknown ABX attribute type")),
        }
    }

    fn decode(mut self, packages: &mut Packages) -> io::Result<()> {
        let mut elements = Vec::new();
        while !self.content.is_empty() {
            match self.take::<1>()?[0] & 0xf {
                0 => {}
                1 => break,
                2 => {
                    let tag = self.interned()?;
                    elements.push(tag);
                    let shared = tag == b"shared-user";
                    let relevant = shared || tag == b"package";
                    let (mut name, mut id) = ("", 0);
                    while self.content.first().is_some_and(|event| event & 0xf == 15) {
                        let kind = self.take::<1>()?[0] & 0xf0;
                        let key = self.interned()?;
                        let value = self.value(kind)?;
                        if !relevant {
                            continue;
                        }
                        if key == b"name"
                            && let Value::String(value) = value
                        {
                            name = std::str::from_utf8(value).map_err(invalid)?;
                        } else if key == b"userId" || (!shared && key == b"sharedUserId") {
                            id = match value {
                                Value::Number(number) => number.try_into().map_err(invalid)?,
                                Value::String(value) => std::str::from_utf8(value)
                                    .map_err(invalid)?
                                    .parse()
                                    .map_err(invalid)?,
                                Value::Other => return Err(invalid("invalid ABX application ID")),
                            };
                        }
                    }
                    if relevant {
                        packages.insert(shared, name, id);
                    }
                }
                3 => {
                    if elements.pop() != Some(self.interned()?) {
                        return Err(invalid("unmatched ABX end tag"));
                    }
                }
                4..=10 => {
                    self.bytes()?;
                }
                _ => return Err(invalid("unexpected ABX token")),
            }
        }
        if elements.is_empty() {
            Ok(())
        } else {
            Err(io::ErrorKind::UnexpectedEof.into())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn shared_user_precedes_first_package_for_every_android_user() {
        let packages = Packages::parse(
            br#"
            <packages>
                <package name="one" sharedUserId="1000"/>
                <package name="two" sharedUserId="1000"/>
                <shared-user name="android.uid.system" userId="1000"/>
                <package name="alpha" userId="10017"/>
                <package name="beta" userId="10017"/>
            </packages>
        "#,
        )
        .unwrap();
        assert_eq!(packages.name(101_000), Some("android.uid.system"));
        assert_eq!(packages.id("android.uid.system"), Some(1000));
        assert_eq!(packages.id("two"), Some(1000));
        assert_eq!(packages.name(210_017), Some("alpha"));
        assert_eq!(packages.name(0), None);
        assert!(Packages::parse(br#"<package name="app" userId="-1"/>"#).is_err());
    }

    #[test]
    fn binary_xml_decodes_interned_strings_from_unrelated_elements() {
        let mut bytes = b"ABX\0\x10\x32\xff\xff\0\x08packages".to_vec();
        bytes.extend(b"\x32\xff\xff\0\x05other\x3f\xff\xff\0\x04name\xff\xff\0\x03app\x33\0\x01");
        bytes.extend(b"\x32\xff\xff\0\x07package\x3f\0\x02\0\x03\x6f\xff\xff\0\x06userId");
        bytes.extend(10_017_i32.to_be_bytes());
        bytes.extend(b"\x33\0\x04\x33\0\0\x11");
        let packages = Packages::parse(&bytes).unwrap();
        assert_eq!(packages.name(110_017), Some("app"));
        assert_eq!(packages.id("app"), Some(10_017));
        assert!(Packages::parse(b"ABX\0\x32\0\x01").is_err());
        assert!(Packages::parse(&bytes[..bytes.len() - 5]).is_err());
    }

    #[test]
    fn package_replacements_refresh_without_erasing_a_good_snapshot_on_failure() {
        let cache = Mutex::new(None);
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("packages.xml");
        let next = directory.path().join("replacement.xml");
        fs::write(&path, r#"<package name="old" userId="10001"/>"#).unwrap();
        let first = snapshot(&cache, &path).unwrap();
        assert!(Arc::ptr_eq(&first, &snapshot(&cache, &path).unwrap()));
        fs::write(&path, "<package").unwrap();
        assert!(Arc::ptr_eq(&first, &snapshot(&cache, &path).unwrap()));
        fs::write(&next, r#"<package name="new" userId="10001"/>"#).unwrap();
        fs::rename(next, &path).unwrap();
        assert_eq!(snapshot(&cache, &path).unwrap().name(10_001), Some("new"));
        assert_eq!(first.name(10_001), Some("old"));
    }

    #[cfg(target_os = "android")]
    #[test]
    #[ignore = "requires a rooted Android emulator with a binary package database"]
    fn binary_catalog_matches_android_framework_xml_conversion() {
        let bytes = fs::read("/data/system/packages.xml").unwrap();
        assert!(bytes.starts_with(b"ABX\0"));
        let directory = tempfile::tempdir().unwrap();
        let input = directory.path().join("packages.abx");
        fs::write(&input, &bytes).unwrap();
        let xml = std::process::Command::new("/system/bin/abx2xml")
            .arg(input)
            .arg("-")
            .output()
            .unwrap();
        assert!(xml.status.success());
        let binary = Packages::parse(&bytes).unwrap();
        let text = Packages::parse(&xml.stdout).unwrap();
        assert!(!binary.ids.is_empty() && !binary.shared_ids.is_empty());
        assert!(binary.ids == text.ids && binary.names == text.names);
        assert!(binary.shared_ids == text.shared_ids && binary.shared_names == text.shared_names);
    }
}
