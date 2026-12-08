//! SOCKS4 and SOCKS4a client/server handshake.
//!
//! Ported from `reference/mihomo/transport/socks4/socks4.go`.

use std::io;
use std::net::Ipv4Addr;

use mahoro_net::auth::AuthStore;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

use crate::socks5::SocksAddr;

pub const VERSION: u8 = 0x04;
pub const CMD_CONNECT: u8 = 0x01;
pub const CMD_BIND: u8 = 0x02;

pub const REPLY_GRANTED: u8 = 90;
pub const REPLY_REJECTED: u8 = 91;
pub const REPLY_IDENTD_FAILED: u8 = 92;
pub const REPLY_IDENTD_MISMATCHED: u8 = 93;

const MAX_NULL_STR_LEN: usize = 256;

fn is_socks4a_reserved_ip(ip: Ipv4Addr) -> bool {
    let o = ip.octets();
    o[0] == 0 && o[1] == 0 && o[2] == 0 && o[3] != 0
}

async fn read_until_null<R: AsyncRead + Unpin>(r: &mut R) -> io::Result<String> {
    let mut buf = Vec::with_capacity(32);
    let mut b = [0u8; 1];
    loop {
        r.read_exact(&mut b).await?;
        if b[0] == 0 {
            return Ok(String::from_utf8_lossy(&buf).into_owned());
        }
        if buf.len() >= MAX_NULL_STR_LEN {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "SOCKS4 null-terminated field exceeds 256 bytes",
            ));
        }
        buf.push(b[0]);
    }
}

/// Performs an async SOCKS4 / SOCKS4a client handshake.
pub async fn client_handshake<IO: AsyncRead + AsyncWrite + Unpin>(
    io: &mut IO,
    target: &SocksAddr,
    user_id: &str,
) -> io::Result<()> {
    let (dst_ip, port, domain) = match target {
        SocksAddr::Ipv4(ip, port) => (*ip, *port, None),
        SocksAddr::Domain(host, port) => (Ipv4Addr::new(0, 0, 0, 1), *port, Some(host.as_str())),
        SocksAddr::Ipv6(_, _) => {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "SOCKS4 does not support IPv6",
            ));
        }
    };

    let mut req = Vec::with_capacity(64);
    req.push(VERSION);
    req.push(CMD_CONNECT);
    req.extend_from_slice(&port.to_be_bytes());
    req.extend_from_slice(&dst_ip.octets());
    req.extend_from_slice(user_id.as_bytes());
    req.push(0);
    if let Some(host) = domain {
        req.extend_from_slice(host.as_bytes());
        req.push(0);
    }
    io.write_all(&req).await?;
    io.flush().await?;

    let mut resp = [0u8; 8];
    io.read_exact(&mut resp).await?;
    if resp[0] != 0x00 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "SOCKS4 reply version mismatch",
        ));
    }
    match resp[1] {
        REPLY_GRANTED => Ok(()),
        REPLY_REJECTED => Err(io::Error::new(
            io::ErrorKind::ConnectionRefused,
            "SOCKS4 request rejected",
        )),
        REPLY_IDENTD_FAILED => Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "SOCKS4 identd failed",
        )),
        REPLY_IDENTD_MISMATCHED => Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "SOCKS4 identd mismatched",
        )),
        code => Err(io::Error::other(format!(
            "SOCKS4 unknown reply code {code}"
        ))),
    }
}

/// Performs an async SOCKS4 / SOCKS4a server handshake, returning `(target, user_id)`.
pub async fn server_handshake<IO: AsyncRead + AsyncWrite + Unpin>(
    io: &mut IO,
    auth: Option<&AuthStore>,
) -> io::Result<(SocksAddr, String)> {
    let mut req = [0u8; 8];
    io.read_exact(&mut req).await?;
    if req[0] != VERSION {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "SOCKS4 version mismatch",
        ));
    }
    if req[1] != CMD_CONNECT {
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "SOCKS4 command not supported",
        ));
    }
    let port = u16::from_be_bytes([req[2], req[3]]);
    let dst_ip = Ipv4Addr::new(req[4], req[5], req[6], req[7]);

    let user = read_until_null(io).await?;
    let target = if is_socks4a_reserved_ip(dst_ip) {
        let host = read_until_null(io).await?;
        SocksAddr::Domain(host, port)
    } else {
        SocksAddr::Ipv4(dst_ip, port)
    };

    let authed = auth.is_none_or(|a| a.is_empty() || a.verify(&user, ""));
    let code = if authed {
        REPLY_GRANTED
    } else {
        REPLY_IDENTD_MISMATCHED
    };

    let mut reply = [0u8; 8];
    reply[0] = 0x00;
    reply[1] = code;
    reply[2..4].copy_from_slice(&req[2..4]);
    reply[4..8].copy_from_slice(&req[4..8]);
    io.write_all(&reply).await?;
    io.flush().await?;

    if !authed {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "SOCKS4 auth failed",
        ));
    }
    Ok((target, user))
}

#[cfg(test)]
mod tests {
    use crate::socks4::{client_handshake, server_handshake};
    use crate::socks5::SocksAddr;

    #[tokio::test]
    async fn socks4a_domain_handshake_roundtrip() {
        let (mut client, mut server) = tokio::io::duplex(512);
        let target = SocksAddr::Domain("example.org".to_string(), 8080);

        let srv = tokio::spawn(async move { server_handshake(&mut server, None).await });
        client_handshake(&mut client, &target, "bob").await.unwrap();
        let (got_target, got_user) = srv.await.unwrap().unwrap();
        assert_eq!(got_target, target);
        assert_eq!(got_user, "bob");
    }
}
