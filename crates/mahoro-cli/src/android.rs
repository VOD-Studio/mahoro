//! Android embedding for a caller-managed VPN service.
//!
//! The host owns VPN routing and supplies the TUN file descriptor. The daemon
//! runs on its own thread without installing process signal handlers. Service
//! startup and shutdown are synchronous so the host can release its resources
//! once a call returns.

mod c_api;
mod java;

use std::io;
use std::net::SocketAddr;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::path::PathBuf;
use std::sync::{Arc, Mutex, Weak, mpsc};
use std::thread;

use mahoro_api::ConfigRuntime;
use mahoro_common::metadata::Network;
use mahoro_core::process::{PackageNameResolver, set_package_name_resolver};
use mahoro_dns::resolver::DnsResolver;
use mahoro_net::dialer::{SocketProtector, set_socket_protector};
use tokio::sync::oneshot;

use crate::{
    ConfigSource, ControllerListeners, DaemonControl, DaemonSignal, Executor, Flags, Settings,
    Tunnel,
};

struct Service {
    shutdown: oneshot::Sender<()>,
    worker: thread::JoinHandle<Result<(), String>>,
    resolver: Weak<DnsResolver>,
}

static SERVICE: Mutex<Option<Service>> = Mutex::new(None);

struct Control {
    ready: mpsc::SyncSender<Weak<DnsResolver>>,
    shutdown: oneshot::Receiver<()>,
}

impl DaemonControl for Control {
    async fn ready(
        &mut self,
        executor: &Executor,
        servers: &ControllerListeners,
    ) -> Result<(), String> {
        if executor.tun_device().await.is_none() {
            return Err("Could not start the application TUN".to_owned());
        }
        if !servers.bound_all(&executor.current().raw) {
            return Err("Could not bind the application controller".to_owned());
        }
        self.ready
            .send(Arc::downgrade(executor.current().tunnel.resolver()))
            .map_err(|error| error.to_string())
    }

    async fn next(&mut self) -> Result<DaemonSignal, String> {
        let _ = (&mut self.shutdown).await;
        Ok(DaemonSignal::Shutdown)
    }
}

struct PreviousHooks {
    protect: Option<Arc<SocketProtector>>,
    owner: Option<Arc<PackageNameResolver>>,
}

impl Drop for PreviousHooks {
    fn drop(&mut self) {
        set_package_name_resolver(self.owner.take());
        set_socket_protector(self.protect.take());
    }
}

fn protect_result(success: bool) -> io::Result<()> {
    if success {
        Ok(())
    } else {
        Err(io::ErrorKind::PermissionDenied.into())
    }
}

fn owner_resolver(
    owner: impl Fn(i32, SocketAddr, SocketAddr) -> io::Result<(i32, String)> + Send + Sync + 'static,
) -> Arc<PackageNameResolver> {
    Arc::new(move |metadata| {
        let protocol = match metadata.network {
            Network::Tcp => libc::IPPROTO_TCP,
            Network::Udp => libc::IPPROTO_UDP,
            _ => return Err(io::ErrorKind::Unsupported.into()),
        };
        let (Some(source), Some(destination)) = (metadata.src_ip, metadata.dst_ip) else {
            return Err(io::ErrorKind::NotFound.into());
        };
        let (uid, package) = owner(
            protocol,
            SocketAddr::new(source, metadata.src_port),
            SocketAddr::new(destination, metadata.dst_port),
        )?;
        metadata.uid = uid.try_into().map_err(|_| io::ErrorKind::NotFound)?;
        Ok(package)
    })
}

#[expect(
    unsafe_code,
    reason = "duplicate a host descriptor without borrowing an unchecked fd"
)]
fn duplicate(fd: i32) -> io::Result<OwnedFd> {
    // SAFETY: F_DUPFD_CLOEXEC takes one integer argument. Invalid descriptors
    // are rejected by the kernel, and each successful call gives us a new fd.
    let copy = unsafe { libc::fcntl(fd, libc::F_DUPFD_CLOEXEC, 3) };
    if copy < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: this is the unique owner of the new descriptor.
    Ok(unsafe { OwnedFd::from_raw_fd(copy) })
}

fn run(
    settings: Settings,
    tun_fd: OwnedFd,
    protect: Arc<SocketProtector>,
    owner: Option<Arc<PackageNameResolver>>,
    control: Control,
) -> Result<(), String> {
    mahoro_common::local_time::initialize();
    settings.initialize().map_err(|error| error.to_string())?;
    let mut config = settings.load().map_err(|error| error.to_string())?;
    let tun = &mut config.raw.tun;
    tun.enable = true;
    tun.file_descriptor = i64::from(tun_fd.as_raw_fd());
    tun.auto_route = false;
    tun.auto_redirect = false;
    tun.auto_detect_interface = false;
    crate::ensure_supported_inbounds(&config)?;
    crate::check_controller(&config.raw)?;
    // Drop the runtime (including any blocking resolver calls) before restoring
    // the hooks or releasing the descriptor owned by this service.
    let _hooks = PreviousHooks {
        protect: set_socket_protector(Some(protect)),
        owner: set_package_name_resolver(owner),
    };
    let runtime = crate::runtime()?;
    runtime.block_on(async {
        Tunnel::prepare_geodata(&config, &settings.home).await?;
        crate::serve_controlled(settings, config, control).await?;
        Ok(())
    })
}

fn start(
    home: PathBuf,
    config: Vec<u8>,
    tun_fd: i32,
    protect: Arc<SocketProtector>,
    owner: Option<Arc<PackageNameResolver>>,
) -> i32 {
    if !home.is_absolute() || config.is_empty() {
        return -libc::EINVAL;
    }
    let Ok(mut service) = SERVICE.try_lock() else {
        return -libc::EBUSY;
    };
    if service.is_some() {
        return -libc::EBUSY;
    }
    let tun_fd = match duplicate(tun_fd) {
        Ok(fd) => fd,
        Err(error) => return -error.raw_os_error().unwrap_or(libc::EBADF),
    };
    let settings = Settings {
        home,
        source: ConfigSource::Bytes(config),
        flags: Flags::default(),
        initialize_file: false,
    };
    let (shutdown, receiver) = oneshot::channel();
    let (ready, startup) = mpsc::sync_channel(0);
    let control = Control {
        ready,
        shutdown: receiver,
    };
    let Ok(worker) = thread::Builder::new()
        .name("mahoro-android".to_owned())
        .spawn(move || run(settings, tun_fd, protect, owner, control))
    else {
        return -libc::EAGAIN;
    };
    let Ok(resolver) = startup.recv() else {
        if let Ok(Err(error)) = worker.join() {
            crate::log_line("error", &error);
        }
        return -libc::EIO;
    };
    *service = Some(Service {
        shutdown,
        worker,
        resolver,
    });
    0
}

fn flush_dns() -> i32 {
    let Ok(service) = SERVICE.try_lock() else {
        return -libc::EBUSY;
    };
    let resolver = service
        .as_ref()
        .and_then(|service| service.resolver.upgrade());
    drop(service);
    DnsResolver::flush_cache_with_default_resolver(resolver.as_deref());
    0
}

fn stop() -> i32 {
    // Joining the service from one of its own callbacks would deadlock.
    if tokio::runtime::Handle::try_current().is_ok() {
        return -libc::EDEADLK;
    }
    let Ok(mut service) = SERVICE.try_lock() else {
        return -libc::EBUSY;
    };
    let Some(Service {
        shutdown, worker, ..
    }) = service.take()
    else {
        return 0;
    };
    let _ = shutdown.send(());
    match worker.join() {
        Ok(Ok(())) => 0,
        _ => -libc::EIO,
    }
}
