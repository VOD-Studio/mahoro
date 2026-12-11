//! Minimal libnftables adapter for systems with the library and no nft program.

#![expect(
    unsafe_code,
    reason = "libnftables exposes a C ABI and opaque contexts"
)]

use std::ffi::{CStr, CString, c_char, c_int, c_uint, c_void};
use std::ptr::NonNull;
use std::sync::Mutex;

use libloading::Library;

const INPUT_JSON: c_uint = 1 << 1;
const OUTPUT_JSON: c_uint = 1 << 4;
static RUN: Mutex<()> = Mutex::new(());

type Create = unsafe extern "C" fn(c_uint) -> *mut c_void;
type Free = unsafe extern "C" fn(*mut c_void);
type SetInputFlags = unsafe extern "C" fn(*mut c_void, c_uint) -> c_uint;
type SetOutputFlags = unsafe extern "C" fn(*mut c_void, c_uint);
type Buffer = unsafe extern "C" fn(*mut c_void) -> c_int;
type GetBuffer = unsafe extern "C" fn(*mut c_void) -> *const c_char;
type Run = unsafe extern "C" fn(*mut c_void, *const c_char) -> c_int;

pub(super) struct NftLibrary {
    _library: Library,
    create: Create,
    free: Free,
    input_flags: Option<SetInputFlags>,
    output_flags: SetOutputFlags,
    buffer_output: Buffer,
    buffer_error: Buffer,
    get_error: GetBuffer,
    run: Run,
}

impl NftLibrary {
    pub(super) fn open() -> Result<Self, libloading::Error> {
        // SAFETY: the system loader locates the versioned libnftables ABI. The handle
        // keeps these functions loaded, with signatures from libnftables.h.
        unsafe {
            let library = Library::new("libnftables.so.1")?;
            Ok(Self {
                create: *library.get::<Create>(b"nft_ctx_new")?,
                free: *library.get::<Free>(b"nft_ctx_free")?,
                input_flags: library
                    .get::<SetInputFlags>(b"nft_ctx_input_set_flags")
                    .ok()
                    .map(|function| *function),
                output_flags: *library.get::<SetOutputFlags>(b"nft_ctx_output_set_flags")?,
                buffer_output: *library.get::<Buffer>(b"nft_ctx_buffer_output")?,
                buffer_error: *library.get::<Buffer>(b"nft_ctx_buffer_error")?,
                get_error: *library.get::<GetBuffer>(b"nft_ctx_get_error_buffer")?,
                run: *library.get::<Run>(b"nft_run_cmd_from_buffer")?,
                _library: library,
            })
        }
    }

    pub(super) fn apply(&self, input: Vec<u8>) -> Result<(), String> {
        let input = CString::new(input).map_err(|error| error.to_string())?;
        let _serial = RUN
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        // SAFETY: each invocation owns a fresh context and serializes calls to the
        // library. Borrowed C buffers are copied before the context is freed.
        unsafe {
            let pointer =
                NonNull::new((self.create)(0)).ok_or("libnftables could not create a context")?;
            let ctx = Context { pointer, api: self };
            let raw = ctx.pointer.as_ptr();
            if let Some(set_input) = self.input_flags {
                set_input(raw, INPUT_JSON);
            }
            (self.output_flags)(raw, OUTPUT_JSON);
            if (self.buffer_output)(raw) != 0 || (self.buffer_error)(raw) != 0 {
                return Err("libnftables could not buffer its output".to_owned());
            }
            if (self.run)(raw, input.as_ptr()) == 0 {
                return Ok(());
            }
            let detail = (self.get_error)(raw);
            let detail = if detail.is_null() {
                "command failed".into()
            } else {
                CStr::from_ptr(detail).to_string_lossy()
            };
            Err(format!("libnftables: {}", detail.trim()))
        }
    }
}

struct Context<'a> {
    pointer: NonNull<c_void>,
    api: &'a NftLibrary,
}

impl Drop for Context<'_> {
    fn drop(&mut self) {
        // SAFETY: the context is owned by this guard and its library is still loaded.
        unsafe { (self.api.free)(self.pointer.as_ptr()) };
    }
}
