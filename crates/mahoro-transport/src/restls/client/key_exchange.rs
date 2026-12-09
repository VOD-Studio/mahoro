use std::cell::RefCell;
use std::mem;

use mahoro_tls::shaped::crypto::ring::kx_group::{SECP256R1, SECP384R1, X25519};
use mahoro_tls::shaped::crypto::{ActiveKeyExchange, SupportedKxGroup};
use mahoro_tls::shaped::{Error, NamedGroup};

#[derive(Debug)]
struct PreparedGroup(&'static dyn SupportedKxGroup);

static GROUPS: [PreparedGroup; 3] = [
    PreparedGroup(X25519),
    PreparedGroup(SECP256R1),
    PreparedGroup(SECP384R1),
];

pub(super) fn supported_groups() -> Vec<&'static dyn SupportedKxGroup> {
    GROUPS
        .iter()
        .map(|group| group as &dyn SupportedKxGroup)
        .collect()
}

#[derive(Default)]
pub(super) struct PreparedKeys(Vec<Box<dyn ActiveKeyExchange>>);

thread_local! {
    static CURRENT: RefCell<PreparedKeys> = RefCell::default();
}

impl SupportedKxGroup for PreparedGroup {
    fn start(&self) -> Result<Box<dyn ActiveKeyExchange>, Error> {
        let prepared = CURRENT.with_borrow_mut(|keys| {
            let position = keys.0.iter().position(|key| key.group() == self.name())?;
            Some(keys.0.swap_remove(position))
        });
        prepared.map_or_else(|| self.0.start(), Ok)
    }

    fn name(&self) -> NamedGroup {
        self.0.name()
    }
}

impl PreparedKeys {
    pub(super) fn generate(secret: &[u8; 32]) -> Result<(Self, [u8; 32]), Error> {
        let mut keys = Vec::with_capacity(GROUPS.len());
        let mut id = [0; 32];
        for (group, range) in GROUPS.iter().zip([0..11, 11..22, 22..32]) {
            let key = group.0.start()?;
            let digest = blake3::keyed_hash(secret, key.pub_key());
            let len = range.len();
            id[range].copy_from_slice(&digest.as_bytes()[..len]);
            keys.push(key);
        }
        Ok((Self(keys), id))
    }

    pub(super) fn with<R>(&mut self, process: impl FnOnce() -> R) -> R {
        // The TLS 1.2 backend starts its chosen exchange synchronously while
        // processing ServerHelloDone. Make the signed keys available for that call only.
        struct Restore<'a>(&'a mut PreparedKeys);

        impl Drop for Restore<'_> {
            fn drop(&mut self) {
                CURRENT.with_borrow_mut(|slot| mem::swap(slot, self.0));
            }
        }

        CURRENT.with_borrow_mut(|slot| mem::swap(slot, self));
        let _restore = Restore(self);
        process()
    }
}
