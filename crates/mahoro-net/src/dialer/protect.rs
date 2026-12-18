//! VPN 宿主在进程内注册的逐 socket 保护策略。

use std::io;
use std::os::fd::{AsFd, BorrowedFd};
use std::sync::{Arc, RwLock};

use socket2::Socket;

/// A synchronous callback invoked before the socket connects or binds.
/// Return an error when the socket cannot be excluded from the VPN.
pub type SocketProtector = dyn Fn(BorrowedFd<'_>) -> io::Result<()> + Send + Sync;

static PROTECTOR: RwLock<Option<Arc<SocketProtector>>> = RwLock::new(None);

pub(super) fn is_active() -> bool {
    PROTECTOR
        .read()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .is_some()
}

/// Installs a VPN socket protector, returning the previous registration.
/// 传入 `None` 恢复平台默认策略。鸿蒙嵌入环境不允许在没有保护器时出站。
/// Active callbacks keep their registration until the current call returns.
pub fn set_socket_protector(
    protector: Option<Arc<SocketProtector>>,
) -> Option<Arc<SocketProtector>> {
    let mut slot = PROTECTOR
        .write()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    std::mem::replace(&mut *slot, protector)
}

pub(super) fn apply(socket: &Socket) -> Option<io::Result<()>> {
    // Release the lock before entering the host, which may replace its callback.
    let protector = PROTECTOR
        .read()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .clone();
    #[cfg(target_env = "ohos")]
    if protector.is_none() {
        return Some(Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "VPN socket protector is not installed",
        )));
    }
    protector.map(|protect| protect(socket.as_fd()))
}
