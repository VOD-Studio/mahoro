use std::io;
use std::net::SocketAddr;
use std::path::Path;
#[cfg(unix)]
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use axum_server::{Control, Handle, Server};
use mahoro_api::Controller;
use mahoro_common::constant::LogLevel;
use mahoro_core::config::RawConfig;
use socket2::{Domain, Protocol, Socket, Type};
use tokio::net::TcpListener;
use tokio::task::JoinSet;

use crate::controller_tls;

#[derive(Default)]
pub(crate) struct ControllerListeners {
    control: Control,
    tasks: JoinSet<io::Result<()>>,
    ui_path: String,
}

impl ControllerListeners {
    pub(crate) async fn replace(
        &mut self,
        home: &Path,
        mut raw: Arc<RawConfig>,
        controller: &Controller,
    ) {
        // Release the old listeners before rebinding, including when a port stays the same.
        self.stop().await;
        self.control = Control::new();
        if !raw.external_ui.is_empty() {
            self.ui_path = home.join(&raw.external_ui).display().to_string();
        }
        if self.ui_path != raw.external_ui {
            Arc::make_mut(&mut raw)
                .external_ui
                .clone_from(&self.ui_path);
        }

        let addr = &raw.external_controller;
        if !addr.is_empty() {
            match bind_tcp(addr, raw.external_controller_routing_mark).await {
                Ok(listener) => {
                    if raw.log_level != LogLevel::Silent
                        && let Ok(address) = listener.local_addr()
                    {
                        crate::info(&format!("RESTful API listening at: {address}"));
                    }
                    let server = Server::<SocketAddr>::from_listener(listener)
                        .handle(Handle::with_control(self.control.clone()));
                    let router = controller.clone().router_with_config(&raw);
                    self.tasks.spawn(server.serve(router.into_make_service()));
                }
                Err(error) => log_error(
                    controller,
                    format!("External controller listen error: {error}"),
                ),
            }
        }
        if !raw.external_controller_tls.is_empty() {
            match controller_tls::bind(home, &raw).await {
                Ok((server, cert_reload)) => {
                    let server = server.handle(Handle::with_control(self.control.clone()));
                    let router = controller.clone().router_with_config(&raw);
                    self.tasks.spawn(async move {
                        let _cert_reload = cert_reload;
                        server.serve(router.into_make_service()).await
                    });
                }
                Err(error) => log_error(
                    controller,
                    format!("External controller tls listen error: {error}"),
                ),
            }
        }
        #[cfg(unix)]
        if !raw.external_controller_unix.is_empty() {
            let path = home.join(&raw.external_controller_unix);
            match bind_unix(path) {
                Ok((listener, cleanup)) => {
                    let server = Server::<std::os::unix::net::SocketAddr>::from_listener(listener)
                        .handle(Handle::with_control(self.control.clone()));
                    let router = controller.clone().unix_router_with_config(&raw);
                    self.tasks.spawn(async move {
                        let _cleanup = cleanup;
                        server.serve(router.into_make_service()).await
                    });
                }
                Err(error) => log_error(
                    controller,
                    format!("External controller unix listen error: {error}"),
                ),
            }
        }
        #[cfg(windows)]
        if !raw.external_controller_pipe.is_empty() {
            use crate::controller_pipe::{PipeAddress, PipeListener};
            let name = &raw.external_controller_pipe;
            match PipeListener::bind(name) {
                Ok(listener) => {
                    if raw.log_level != LogLevel::Silent {
                        crate::info(&format!("RESTful API pipe listening at: {name}"));
                    }
                    let server = Server::<PipeAddress>::from_listener(listener)
                        .handle(Handle::with_control(self.control.clone()));
                    let router = controller.clone().local_router_with_config(&raw);
                    self.tasks.spawn(server.serve(router.into_make_service()));
                }
                Err(error) => log_error(
                    controller,
                    format!("External controller pipe listen error: {error}"),
                ),
            }
        }
    }

    pub(crate) async fn wait_for_exit(&mut self, controller: &Controller) {
        match self.tasks.join_next().await {
            Some(Ok(Err(error))) => log_error(
                controller,
                format!("External controller serve error: {error}"),
            ),
            Some(Err(error)) => log_error(
                controller,
                format!("External controller serve error: {error}"),
            ),
            Some(Ok(Ok(()))) => {}
            None => std::future::pending::<()>().await,
        }
    }

    pub(crate) async fn drain(&mut self, deadline: Duration) {
        self.control.graceful_shutdown(Some(deadline));
        let _ = tokio::time::timeout(deadline, async {
            while self.tasks.join_next().await.is_some() {}
        })
        .await;
    }

    pub(crate) async fn stop(&mut self) {
        self.control.shutdown();
        self.tasks.shutdown().await;
    }
}

fn log_error(controller: &Controller, message: String) {
    eprintln!("{message}");
    controller.log(LogLevel::Error, message);
}

pub(crate) async fn bind_tcp(address: &str, mark: i32) -> io::Result<TcpListener> {
    let wildcard = address.starts_with(':');
    let address = if wildcard {
        format!("[::]{address}")
    } else {
        address.to_owned()
    };
    let mut error = io::Error::new(io::ErrorKind::AddrNotAvailable, "no controller addresses");
    for address in tokio::net::lookup_host(address).await? {
        let result = (|| {
            let socket = Socket::new(
                Domain::for_address(address),
                Type::STREAM,
                Some(Protocol::TCP),
            )?;
            #[cfg(not(windows))]
            socket.set_reuse_address(true)?;
            if wildcard {
                socket.set_only_v6(false)?;
            }
            #[cfg(target_os = "linux")]
            if mark != 0 {
                socket.set_mark(mark as u32)?;
            }
            #[cfg(not(target_os = "linux"))]
            let _ = mark;
            socket.bind(&address.into())?;
            socket.listen(1024)?;
            socket.set_nonblocking(true)?;
            TcpListener::from_std(socket.into())
        })();
        match result {
            Ok(listener) => return Ok(listener),
            Err(err) => error = err,
        }
    }
    Err(error)
}

#[cfg(unix)]
struct UnixSocket(PathBuf);

#[cfg(unix)]
impl Drop for UnixSocket {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

#[cfg(unix)]
fn bind_unix(path: PathBuf) -> io::Result<(tokio::net::UnixListener, UnixSocket)> {
    use std::os::unix::fs::PermissionsExt;
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let listener = tokio::net::UnixListener::bind(&path)?;
    let cleanup = UnixSocket(path);
    std::fs::set_permissions(&cleanup.0, std::fs::Permissions::from_mode(0o600))?;
    Ok((listener, cleanup))
}
