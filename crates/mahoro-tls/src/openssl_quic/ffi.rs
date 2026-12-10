//! The external QUIC TLS record callbacks from OpenSSL's ssl.h and core_dispatch.h.

use std::collections::VecDeque;
use std::ffi::{c_int, c_void};
use std::ptr;
use std::slice;
use std::sync::{Arc, Mutex, MutexGuard};

use foreign_types::ForeignType;
use openssl::error::ErrorStack;
use openssl::ssl::{Ssl, SslContext};
use openssl_sys as sys;
use zeroize::Zeroizing;

use super::keys::{Cipher, Secrets};

const INITIAL: usize = 0;
const HANDSHAKE: usize = 1;
const APPLICATION: usize = 2;
const MAX_RECORD: usize = 16 * 1024;

#[derive(Default)]
struct TrafficSecrets {
    read: Option<Zeroizing<Vec<u8>>>,
    write: Option<Zeroizing<Vec<u8>>>,
}

#[derive(Default)]
struct Records {
    receive: VecDeque<Box<[u8]>>,
    borrowed: Option<Box<[u8]>>,
    send: [Vec<u8>; 3],
    write_level: usize,
    secrets: [TrafficSecrets; 3],
    peer_parameters: Option<Vec<u8>>,
    alert: Option<u8>,
}

pub(super) struct Tls {
    // Drop SSL before releasing any storage borrowed through its callbacks.
    pub(super) ssl: Ssl,
    records: Arc<Mutex<Records>>,
    local_parameters: Vec<u8>,
}

impl Tls {
    pub(super) fn new(context: &SslContext, local_parameters: Vec<u8>) -> Result<Self, ErrorStack> {
        let mut ssl = Ssl::new(context)?;
        ssl.set_accept_state();
        if mahoro_common::ntp::offset() != 0 {
            let timestamp = mahoro_common::ntp::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_secs();
            ssl.param_mut().set_time(timestamp as _);
        }
        let tls = Self {
            ssl,
            records: Arc::default(),
            local_parameters,
        };
        // SAFETY: the dispatch table is static. The session retains the registered callback
        // state and parameter buffer until after SSL is freed.
        let configured = unsafe {
            SSL_set_quic_tls_cbs(
                tls.ssl.as_ptr(),
                DISPATCH.as_ptr(),
                Arc::as_ptr(&tls.records).cast_mut().cast(),
            ) == 1
                && SSL_set_quic_tls_transport_params(
                    tls.ssl.as_ptr(),
                    tls.local_parameters.as_ptr(),
                    tls.local_parameters.len(),
                ) == 1
        };
        if !configured {
            return Err(ErrorStack::get());
        }
        Ok(tls)
    }

    pub(super) fn read(&mut self, input: &[u8]) -> Result<(), ErrorStack> {
        lock(&self.records)
            .receive
            .extend(input.chunks(MAX_RECORD).map(Box::from));
        // SAFETY: the SSL and callback state are owned by this session. No Rust references to the
        // callback state remain live across the call. No application data is read through TLS.
        unsafe {
            sys::ERR_clear_error();
            let pointer = self.ssl.as_ptr();
            let result = if self.ssl.is_init_finished() {
                let mut read = 0;
                sys::SSL_read_ex(pointer, ptr::null_mut(), 0, &mut read)
            } else {
                sys::SSL_do_handshake(pointer)
            };
            if result == 1 || sys::SSL_get_error(pointer, result) == sys::SSL_ERROR_WANT_READ {
                Ok(())
            } else {
                Err(ErrorStack::get())
            }
        }
    }

    pub(super) fn parameters(&self) -> Option<Vec<u8>> {
        lock(&self.records).peer_parameters.clone()
    }

    pub(super) fn alert(&self) -> Option<u8> {
        lock(&self.records).alert
    }

    pub(super) fn take_output(&mut self, level: usize, out: &mut Vec<u8>) {
        out.append(&mut lock(&self.records).send[level]);
    }

    pub(super) fn take_secrets(&mut self, level: usize, version2: bool) -> Option<Secrets> {
        let cipher = Cipher::from_wire(self.ssl.current_cipher()?.protocol_id())?;
        let mut records = lock(&self.records);
        let secrets = &mut records.secrets[level];
        if secrets.read.as_ref()?.len() != cipher.secret_len()
            || secrets.write.as_ref()?.len() != cipher.secret_len()
        {
            return None;
        }
        Some(Secrets {
            local: secrets.write.take()?,
            remote: secrets.read.take()?,
            cipher,
            version2,
        })
    }

    pub(super) fn export_keying_material(
        &self,
        output: &mut [u8],
        label: &[u8],
        context: &[u8],
    ) -> Result<(), ErrorStack> {
        // SAFETY: `self.ssl` is valid and all slices remain live for the duration of the FFI call.
        // OpenSSL's `SSL_export_keying_material` accepts arbitrary byte slices for label and context.
        let ok = unsafe {
            sys::SSL_export_keying_material(
                self.ssl.as_ptr(),
                output.as_mut_ptr(),
                output.len(),
                label.as_ptr().cast(),
                label.len(),
                context.as_ptr(),
                context.len(),
                1,
            )
        };
        if ok == 1 {
            Ok(())
        } else {
            Err(ErrorStack::get())
        }
    }
}

fn lock(records: &Mutex<Records>) -> MutexGuard<'_, Records> {
    records
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

#[repr(C)]
struct Dispatch {
    id: c_int,
    function: Option<unsafe extern "C" fn()>,
}

impl Dispatch {
    const fn new(id: c_int, function: unsafe extern "C" fn()) -> Self {
        Self {
            id,
            function: Some(function),
        }
    }
}

// OpenSSL uses a generic function pointer in OSSL_DISPATCH, then invokes each function
// with the prototype specified by its ID in core_dispatch.h.
static DISPATCH: [Dispatch; 7] = unsafe {
    [
        Dispatch::new(2001, std::mem::transmute::<Send, Erased>(send)),
        Dispatch::new(2002, std::mem::transmute::<Receive, Erased>(receive)),
        Dispatch::new(2003, std::mem::transmute::<Release, Erased>(release)),
        Dispatch::new(2004, std::mem::transmute::<Secret, Erased>(secret)),
        Dispatch::new(2005, std::mem::transmute::<Parameters, Erased>(parameters)),
        Dispatch::new(2006, std::mem::transmute::<Alert, Erased>(alert)),
        Dispatch {
            id: 0,
            function: None,
        },
    ]
};

type Erased = unsafe extern "C" fn();
type Send = unsafe extern "C" fn(*mut sys::SSL, *const u8, usize, *mut usize, *mut c_void) -> c_int;
type Receive =
    unsafe extern "C" fn(*mut sys::SSL, *mut *const u8, *mut usize, *mut c_void) -> c_int;
type Release = unsafe extern "C" fn(*mut sys::SSL, usize, *mut c_void) -> c_int;
type Secret =
    unsafe extern "C" fn(*mut sys::SSL, u32, c_int, *const u8, usize, *mut c_void) -> c_int;
type Parameters = unsafe extern "C" fn(*mut sys::SSL, *const u8, usize, *mut c_void) -> c_int;
type Alert = unsafe extern "C" fn(*mut sys::SSL, u8, *mut c_void) -> c_int;

unsafe extern "C" {
    fn SSL_set_quic_tls_cbs(
        ssl: *mut sys::SSL,
        dispatch: *const Dispatch,
        state: *mut c_void,
    ) -> c_int;
    fn SSL_set_quic_tls_transport_params(
        ssl: *mut sys::SSL,
        params: *const u8,
        length: usize,
    ) -> c_int;
}

unsafe extern "C" fn send(
    _: *mut sys::SSL,
    data: *const u8,
    length: usize,
    sent: *mut usize,
    state: *mut c_void,
) -> c_int {
    // SAFETY: OpenSSL supplies the output pointer and a readable buffer for this callback.
    // The user-data pointer is the live, exclusively accessed Records allocated in Tls::new.
    unsafe {
        let mut records = lock(&*state.cast::<Mutex<Records>>());
        if length != 0 {
            let level = records.write_level;
            records.send[level].extend_from_slice(slice::from_raw_parts(data, length));
        }
        *sent = length;
    }
    1
}

unsafe extern "C" fn receive(
    _: *mut sys::SSL,
    data: *mut *const u8,
    length: *mut usize,
    state: *mut c_void,
) -> c_int {
    // SAFETY: OpenSSL supplies writable outputs and only holds one record at a time.
    // The returned allocation is retained in Records until the release callback.
    unsafe {
        let mut records = lock(&*state.cast::<Mutex<Records>>());
        if records.borrowed.is_some() {
            return 0;
        }
        records.borrowed = records.receive.pop_front();
        (*data, *length) = records
            .borrowed
            .as_ref()
            .map_or((ptr::null(), 0), |bytes| (bytes.as_ptr(), bytes.len()));
    }
    1
}

unsafe extern "C" fn release(_: *mut sys::SSL, length: usize, state: *mut c_void) -> c_int {
    // SAFETY: the record released by OpenSSL is no longer referenced by the TLS stack.
    let mut records = lock(unsafe { &*state.cast::<Mutex<Records>>() });
    let borrowed = records.borrowed.take();
    c_int::from(borrowed.as_ref().map_or(0, |bytes| bytes.len()) == length)
}

unsafe extern "C" fn secret(
    _: *mut sys::SSL,
    level: u32,
    direction: c_int,
    secret: *const u8,
    length: usize,
    state: *mut c_void,
) -> c_int {
    let level = match level {
        0 => INITIAL,
        2 => HANDSHAKE,
        3 => APPLICATION,
        _ => return 0,
    };
    if !matches!(length, 32 | 48) {
        return 0;
    }
    // SAFETY: OpenSSL guarantees a readable secret buffer for the duration of this callback.
    let (mut records, secret) = unsafe {
        (
            lock(&*state.cast::<Mutex<Records>>()),
            slice::from_raw_parts(secret, length),
        )
    };
    let secret = Zeroizing::new(secret.to_vec());
    match direction {
        0 => records.secrets[level].read = Some(secret),
        1 => {
            records.secrets[level].write = Some(secret);
            records.write_level = level;
        }
        _ => return 0,
    }
    1
}

unsafe extern "C" fn parameters(
    _: *mut sys::SSL,
    data: *const u8,
    length: usize,
    state: *mut c_void,
) -> c_int {
    // SAFETY: OpenSSL guarantees a readable parameter buffer until this callback returns.
    unsafe {
        let mut records = lock(&*state.cast::<Mutex<Records>>());
        records.peer_parameters = Some(if length == 0 {
            Vec::new()
        } else {
            slice::from_raw_parts(data, length).to_vec()
        });
    }
    1
}

unsafe extern "C" fn alert(_: *mut sys::SSL, code: u8, state: *mut c_void) -> c_int {
    // SAFETY: the callback state remains live for the whole SSL session.
    unsafe { lock(&*state.cast::<Mutex<Records>>()).alert = Some(code) };
    1
}
