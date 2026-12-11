//! AnyTLS authentication, record padding and multiplexed sessions.

mod padding;
mod pipe;
mod session;
mod util;

use std::io;

use tokio::io::{AsyncRead, AsyncReadExt};

pub use padding::{DEFAULT_PADDING_SCHEME, PaddingScheme};
pub use session::{ClientPadding, ClientSession, PoolOptions, SessionPool, Stream, serve};

/// Checks the password digest before consuming padding and leaves session data unread.
pub async fn read_authentication<User>(
    stream: &mut (impl AsyncRead + Unpin),
    authenticate: impl FnOnce(&[u8; 32]) -> Option<User>,
) -> io::Result<User> {
    let mut header = [0; 34];
    stream.read_exact(&mut header).await?;
    let [digest @ .., high, low] = header;
    let user = authenticate(&digest).ok_or(io::ErrorKind::PermissionDenied)?;
    let length = u64::from(u16::from_be_bytes([high, low]));
    if tokio::io::copy(&mut stream.take(length), &mut tokio::io::sink()).await? != length {
        return Err(io::ErrorKind::UnexpectedEof.into());
    }
    Ok(user)
}
