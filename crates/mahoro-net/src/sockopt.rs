use std::io;
use std::os::fd::AsRawFd;

pub(crate) fn set_tcp_option(
    socket: &impl AsRawFd,
    option: libc::c_int,
    value: libc::c_int,
) -> io::Result<()> {
    set_tcp_bytes(socket, option, &value.to_ne_bytes())
}

#[expect(
    unsafe_code,
    reason = "socket2 has no typed options for these TCP extensions"
)]
pub(crate) fn set_tcp_bytes(
    socket: &impl AsRawFd,
    option: libc::c_int,
    value: &[u8],
) -> io::Result<()> {
    // SAFETY: setsockopt borrows a live descriptor and reads the initialized byte slice.
    let result = unsafe {
        libc::setsockopt(
            socket.as_raw_fd(),
            libc::IPPROTO_TCP,
            option,
            value.as_ptr().cast(),
            value.len() as libc::socklen_t,
        )
    };
    if result < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}
