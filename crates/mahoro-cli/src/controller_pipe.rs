use std::ffi::OsStr;
use std::io;
use std::os::windows::ffi::OsStrExt;
use std::os::windows::io::{FromRawHandle, IntoRawHandle, OwnedHandle};
use std::ptr;
use std::sync::Arc;

use axum_server::{AddrListener, Address};
use tokio::net::windows::named_pipe::{NamedPipeServer, ServerOptions};
use tokio::sync::Mutex;
use windows_sys::Win32::Foundation::{
    ERROR_ACCESS_DENIED, ERROR_ALREADY_EXISTS, ERROR_SUCCESS, GetLastError, INVALID_HANDLE_VALUE,
    LocalFree, SetLastError,
};
use windows_sys::Win32::Security::Authorization::{
    ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
};
use windows_sys::Win32::Security::{PSECURITY_DESCRIPTOR, SECURITY_ATTRIBUTES};
use windows_sys::Win32::Storage::FileSystem::{
    FILE_FLAG_FIRST_PIPE_INSTANCE, FILE_FLAG_OVERLAPPED, PIPE_ACCESS_DUPLEX,
};
use windows_sys::Win32::System::Pipes::{
    CreateNamedPipeW, PIPE_REJECT_REMOTE_CLIENTS, PIPE_TYPE_BYTE, PIPE_UNLIMITED_INSTANCES,
};

const PIPE_PREFIX: &str = r"\\.\pipe\";
const DEFAULT_SDDL: &str = "D:PAI(A;OICI;GWGR;;;BU)(A;OICI;GWGR;;;SY)";
const BUFFER_SIZE: u32 = 256 * 1024;

#[derive(Clone)]
pub(crate) struct PipeAddress(Arc<str>);

impl Address for PipeAddress {
    type Stream = NamedPipeServer;
    type Listener = PipeListener;
}

pub(crate) struct PipeListener {
    address: PipeAddress,
    options: ServerOptions,
    waiting: Mutex<NamedPipeServer>,
}

impl PipeListener {
    pub(crate) fn bind(name: &str) -> io::Result<Self> {
        if !name.starts_with(PIPE_PREFIX) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("windows namedpipe must start with \"{PIPE_PREFIX}\""),
            ));
        }
        if name.as_bytes().contains(&0) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "named pipe address contains NUL",
            ));
        }
        let mut options = ServerOptions::new();
        options
            .in_buffer_size(BUFFER_SIZE)
            .out_buffer_size(BUFFER_SIZE)
            .reject_remote_clients(true);
        let waiting = first_instance(name)?;
        Ok(Self {
            address: PipeAddress(Arc::from(name)),
            options,
            waiting: Mutex::new(waiting),
        })
    }
}

impl AddrListener<NamedPipeServer, PipeAddress> for PipeListener {
    async fn bind_to(addr: PipeAddress) -> io::Result<Self> {
        Self::bind(&addr.0)
    }

    async fn accept_stream(&self) -> io::Result<(NamedPipeServer, PipeAddress)> {
        let mut waiting = self.waiting.lock().await;
        let connected = waiting.connect().await;
        // Keep a listening instance available and retain the pipe's original DACL.
        let next = self.options.create(self.address.0.as_ref())?;
        let connection = std::mem::replace(&mut *waiting, next);
        connected?;
        Ok((connection, self.address.clone()))
    }

    fn get_local_addr(&self) -> io::Result<PipeAddress> {
        Ok(self.address.clone())
    }
}

struct SecurityDescriptor(PSECURITY_DESCRIPTOR);

impl SecurityDescriptor {
    #[expect(
        unsafe_code,
        reason = "Windows parses and allocates named pipe security descriptors"
    )]
    fn parse(sddl: &OsStr) -> io::Result<Self> {
        let mut encoded: Vec<_> = sddl.encode_wide().collect();
        if encoded.contains(&0) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "named pipe SDDL contains NUL",
            ));
        }
        encoded.push(0);
        let mut descriptor = ptr::null_mut();
        // SAFETY: encoded is null-terminated and descriptor is an initialized out parameter.
        let result = unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                encoded.as_ptr(),
                SDDL_REVISION_1,
                &mut descriptor,
                ptr::null_mut(),
            )
        };
        if result == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(Self(descriptor))
    }
}

impl Drop for SecurityDescriptor {
    #[expect(unsafe_code, reason = "Windows requires LocalFree for this descriptor")]
    fn drop(&mut self) {
        // SAFETY: parse transfers ownership of the LocalAlloc allocation to this guard.
        unsafe { LocalFree(self.0) };
    }
}

#[expect(
    unsafe_code,
    reason = "Win32 exposes the named pipe creation result and its security attributes together"
)]
fn first_instance(name: &str) -> io::Result<NamedPipeServer> {
    let sddl = std::env::var_os("LISTEN_NAMEDPIPE_SDDL").filter(|value| !value.is_empty());
    let descriptor =
        SecurityDescriptor::parse(sddl.as_deref().unwrap_or(OsStr::new(DEFAULT_SDDL)))?;
    let attributes = SECURITY_ATTRIBUTES {
        nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: descriptor.0,
        bInheritHandle: 0,
    };
    let name: Vec<_> = OsStr::new(name).encode_wide().chain([0]).collect();
    // SAFETY: name is null-terminated. The attributes and descriptor live through the call.
    let (handle, error) = unsafe {
        SetLastError(ERROR_SUCCESS);
        let handle = CreateNamedPipeW(
            name.as_ptr(),
            PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED | FILE_FLAG_FIRST_PIPE_INSTANCE,
            PIPE_TYPE_BYTE | PIPE_REJECT_REMOTE_CLIENTS,
            PIPE_UNLIMITED_INSTANCES,
            BUFFER_SIZE,
            BUFFER_SIZE,
            0,
            &attributes,
        );
        (handle, GetLastError())
    };
    if handle == INVALID_HANDLE_VALUE {
        return Err(io::Error::from_raw_os_error(error as i32));
    }
    // SAFETY: CreateNamedPipeW gave us ownership of a valid handle.
    let handle = unsafe { OwnedHandle::from_raw_handle(handle) };
    // Some Win32 implementations report a name collision alongside a valid handle.
    if error == ERROR_ALREADY_EXISTS {
        return Err(io::Error::from_raw_os_error(ERROR_ACCESS_DENIED as i32));
    }
    // SAFETY: the handle uses overlapped I/O, and Tokio takes ownership of it.
    unsafe { NamedPipeServer::from_raw_handle(handle.into_raw_handle()) }
}
