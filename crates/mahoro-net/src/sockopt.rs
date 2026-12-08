use std::io;
use std::os::fd::AsRawFd;

use socket2::Socket;

#[expect(
    unsafe_code,
    reason = "socket2 has no typed TCP Fast Open socket options"
)]
pub(crate) fn set_tcp_option(
    socket: &Socket,
    option: libc::c_int,
    value: libc::c_int,
) -> io::Result<()> {
    // SAFETY: setsockopt borrows the live descriptor and reads one initialized c_int.
    let result = unsafe {
        libc::setsockopt(
            socket.as_raw_fd(),
            libc::IPPROTO_TCP,
            option,
            (&raw const value).cast(),
            size_of_val(&value) as libc::socklen_t,
        )
    };
    if result < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}
