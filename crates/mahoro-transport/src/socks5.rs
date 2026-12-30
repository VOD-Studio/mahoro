//! SOCKS5 wire address codec, client/server handshake, and RFC 1928 UDP packet framing.
//!
//! Ported from `reference/mihomo/transport/socks5/socks5.go`.

use std::fmt;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use mahoro_net::auth::AuthStore;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

pub const VERSION: u8 = 0x05;

pub const ATYP_IPV4: u8 = 0x01;
pub const ATYP_DOMAIN: u8 = 0x03;
pub const ATYP_IPV6: u8 = 0x04;

pub const CMD_CONNECT: u8 = 0x01;
pub const CMD_BIND: u8 = 0x02;
pub const CMD_UDP_ASSOCIATE: u8 = 0x03;

/// SOCKS5 target address (`ATYP + ADDR + PORT`), also shared by Shadowsocks, Trojan, and VLESS.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum SocksAddr {
    Ipv4(Ipv4Addr, u16),
    Ipv6(Ipv6Addr, u16),
    Domain(String, u16),
}

impl SocksAddr {
    /// Constructs a [`SocksAddr`] from a [`SocketAddr`].
    #[must_use]
    pub const fn from_socket_addr(addr: SocketAddr) -> Self {
        match addr {
            SocketAddr::V4(v4) => Self::Ipv4(*v4.ip(), v4.port()),
            SocketAddr::V6(v6) => Self::Ipv6(*v6.ip(), v6.port()),
        }
    }

    /// Parses a `host:port` string (or `[ipv6]:port`) into a [`SocksAddr`].
    pub fn parse_host_port(host: &str, port: u16) -> Self {
        if let Ok(ip) = host.parse::<IpAddr>() {
            match ip {
                IpAddr::V4(v4) => Self::Ipv4(v4, port),
                IpAddr::V6(v6) => Self::Ipv6(v6, port),
            }
        } else {
            Self::Domain(host.to_string(), port)
        }
    }

    /// Returns the port number.
    #[must_use]
    pub const fn port(&self) -> u16 {
        match self {
            Self::Ipv4(_, p) | Self::Ipv6(_, p) | Self::Domain(_, p) => *p,
        }
    }

    /// Converts IP variants into a [`SocketAddr`]; returns `None` for domain addresses.
    #[must_use]
    pub const fn to_socket_addr(&self) -> Option<SocketAddr> {
        match self {
            Self::Ipv4(ip, port) => Some(SocketAddr::new(IpAddr::V4(*ip), *port)),
            Self::Ipv6(ip, port) => Some(SocketAddr::new(IpAddr::V6(*ip), *port)),
            Self::Domain(_, _) => None,
        }
    }

    /// The tunnel accepts numeric literals in a SOCKS domain field. Keep the
    /// original wire representation until the address is used for routing.
    #[must_use]
    pub fn routing_address(&self) -> Option<SocketAddr> {
        let ip = match self {
            Self::Ipv4(ip, _) => IpAddr::V4(*ip),
            Self::Ipv6(ip, _) => IpAddr::V6(*ip),
            Self::Domain(host, _) => host.parse().ok()?,
        };
        Some(SocketAddr::new(ip.to_canonical(), self.port()))
    }

    /// Sing packet readers promote numeric domains to IPs. For an FQDN the
    /// tunnel uses the association's initial endpoint, including its port.
    pub fn sing_udp_source(&self, initial: SocketAddr) -> io::Result<SocketAddr> {
        match self {
            Self::Domain(host, port) => sing_domain_source(host, *port, initial),
            Self::Ipv4(ip, port) => Ok(SocketAddr::new((*ip).into(), *port)),
            Self::Ipv6(ip, port) => Ok(SocketAddr::new(IpAddr::V6(*ip).to_canonical(), *port)),
        }
    }

    /// Encodes this address in RFC 1928 wire format (`ATYP + DST.ADDR + DST.PORT`).
    pub fn encode(&self, out: &mut Vec<u8>) -> io::Result<()> {
        match self {
            Self::Ipv4(ip, port) => {
                out.push(ATYP_IPV4);
                out.extend_from_slice(&ip.octets());
                out.extend_from_slice(&port.to_be_bytes());
            }
            Self::Ipv6(ip, port) => {
                out.push(ATYP_IPV6);
                out.extend_from_slice(&ip.octets());
                out.extend_from_slice(&port.to_be_bytes());
            }
            Self::Domain(host, port) => {
                let bytes = host.as_bytes();
                let len = u8::try_from(bytes.len()).map_err(|_| {
                    io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "SOCKS5 domain exceeds 255 bytes",
                    )
                })?;
                out.push(ATYP_DOMAIN);
                out.push(len);
                out.extend_from_slice(bytes);
                out.extend_from_slice(&port.to_be_bytes());
            }
        }
        Ok(())
    }

    /// Convenience helper returning the encoded wire bytes.
    pub fn to_bytes(&self) -> io::Result<Vec<u8>> {
        let mut out = Vec::with_capacity(32);
        self.encode(&mut out)?;
        Ok(out)
    }

    /// Decodes a [`SocksAddr`] from a byte slice, returning `(addr, bytes_consumed)`.
    pub fn decode_slice(buf: &[u8]) -> io::Result<(Self, usize)> {
        let Some(&family) = buf.first() else {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "empty SOCKS5 address",
            ));
        };
        Self::decode_slice_with_family(buf, family)
    }

    pub(crate) fn decode_slice_with_family(buf: &[u8], family: u8) -> io::Result<(Self, usize)> {
        match family {
            ATYP_IPV4 => {
                if buf.len() < 1 + 4 + 2 {
                    return Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "truncated SOCKS5 IPv4 address",
                    ));
                }
                let ip = Ipv4Addr::new(buf[1], buf[2], buf[3], buf[4]);
                let port = u16::from_be_bytes([buf[5], buf[6]]);
                Ok((Self::Ipv4(ip, port), 7))
            }
            ATYP_IPV6 => {
                if buf.len() < 1 + 16 + 2 {
                    return Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "truncated SOCKS5 IPv6 address",
                    ));
                }
                let octets: [u8; 16] = buf[1..17].try_into().expect("16 bytes");
                let ip = Ipv6Addr::from(octets);
                let port = u16::from_be_bytes([buf[17], buf[18]]);
                Ok((Self::Ipv6(ip, port), 19))
            }
            ATYP_DOMAIN => {
                if buf.len() < 2 {
                    return Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "truncated SOCKS5 domain length",
                    ));
                }
                let len = usize::from(buf[1]);
                if buf.len() < 2 + len + 2 {
                    return Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "truncated SOCKS5 domain address",
                    ));
                }
                let host = std::str::from_utf8(&buf[2..2 + len])
                    .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "non-UTF-8 domain"))?
                    .to_string();
                let port = u16::from_be_bytes([buf[2 + len], buf[3 + len]]);
                Ok((Self::Domain(host, port), 4 + len))
            }
            atyp => Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("unsupported SOCKS5 address type: {atyp:#x}"),
            )),
        }
    }

    /// Reads an RFC 1928 address directly from an async stream.
    pub async fn read_async<R: AsyncRead + Unpin + ?Sized>(r: &mut R) -> io::Result<Self> {
        let mut atyp = [0u8; 1];
        r.read_exact(&mut atyp).await?;
        match atyp[0] {
            ATYP_IPV4 => {
                let mut rest = [0u8; 6];
                r.read_exact(&mut rest).await?;
                let ip = Ipv4Addr::new(rest[0], rest[1], rest[2], rest[3]);
                let port = u16::from_be_bytes([rest[4], rest[5]]);
                Ok(Self::Ipv4(ip, port))
            }
            ATYP_IPV6 => {
                let mut rest = [0u8; 18];
                r.read_exact(&mut rest).await?;
                let octets: [u8; 16] = rest[..16].try_into().expect("16 bytes");
                let port = u16::from_be_bytes([rest[16], rest[17]]);
                Ok(Self::Ipv6(Ipv6Addr::from(octets), port))
            }
            ATYP_DOMAIN => {
                let mut len_buf = [0u8; 1];
                r.read_exact(&mut len_buf).await?;
                let len = usize::from(len_buf[0]);
                let mut rest = vec![0u8; len + 2];
                r.read_exact(&mut rest).await?;
                let host = String::from_utf8(rest[..len].to_vec())
                    .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "non-UTF-8 domain"))?;
                let port = u16::from_be_bytes([rest[len], rest[len + 1]]);
                Ok(Self::Domain(host, port))
            }
            other => Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("unsupported SOCKS5 address type: {other:#x}"),
            )),
        }
    }
}

pub(crate) fn sing_domain_source(
    host: &str,
    port: u16,
    initial: SocketAddr,
) -> io::Result<SocketAddr> {
    let literal = host
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(host);
    if let Ok(ip) = literal.parse::<IpAddr>() {
        return Ok(SocketAddr::new(ip.to_canonical(), port));
    }
    // Only a valid sing FQDN may fall back. Don't turn malformed addresses
    // into replies from an unrelated endpoint.
    let name = host.strip_suffix('.').unwrap_or(host);
    if host == "."
        || (name.len() <= 253
            && name
                .bytes()
                .any(|b| b.is_ascii_alphabetic() || matches!(b, b'_' | b'-'))
            && name.split('.').all(|label| {
                !label.is_empty()
                    && label.len() <= 63
                    && !label.starts_with('-')
                    && !label.ends_with('-')
                    && label
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
            }))
    {
        Ok(initial)
    } else {
        Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid sing UDP source",
        ))
    }
}

impl fmt::Display for SocksAddr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Ipv4(ip, port) => write!(f, "{ip}:{port}"),
            Self::Ipv6(ip, port) => write!(f, "[{ip}]:{port}"),
            Self::Domain(host, port) => write!(f, "{host}:{port}"),
        }
    }
}

/// Optional username/password credentials for RFC 1929 SOCKS5 auth.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Socks5User {
    pub username: String,
    pub password: String,
}

/// Performs an async SOCKS5 client handshake (RFC 1928 + RFC 1929) and returns the server's BND.ADDR.
pub async fn client_handshake<IO: AsyncRead + AsyncWrite + Unpin>(
    io: &mut IO,
    target: &SocksAddr,
    command: u8,
    user: Option<&Socks5User>,
) -> io::Result<SocksAddr> {
    if user.is_some() {
        io.write_all(&[VERSION, 1, 0x02]).await?;
    } else {
        io.write_all(&[VERSION, 1, 0x00]).await?;
    }

    let mut method_resp = [0u8; 2];
    io.read_exact(&mut method_resp).await?;
    if method_resp[0] != VERSION {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "SOCKS5 version mismatch",
        ));
    }

    match method_resp[1] {
        0x00 => {}
        0x02 => {
            let creds = user.ok_or_else(|| {
                io::Error::new(io::ErrorKind::PermissionDenied, "SOCKS5 auth required")
            })?;
            let u_bytes = creds.username.as_bytes();
            let p_bytes = creds.password.as_bytes();
            let u_len = u8::try_from(u_bytes.len())
                .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "username too long"))?;
            let p_len = u8::try_from(p_bytes.len())
                .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "password too long"))?;
            let mut auth_msg = Vec::with_capacity(3 + u_bytes.len() + p_bytes.len());
            auth_msg.push(0x01);
            auth_msg.push(u_len);
            auth_msg.extend_from_slice(u_bytes);
            auth_msg.push(p_len);
            auth_msg.extend_from_slice(p_bytes);
            io.write_all(&auth_msg).await?;

            let mut auth_resp = [0u8; 2];
            io.read_exact(&mut auth_resp).await?;
            if auth_resp[1] != 0x00 {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "SOCKS5 auth failed",
                ));
            }
        }
        other => {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!("SOCKS5 server selected unsupported auth method {other:#x}"),
            ));
        }
    }

    let mut req = Vec::with_capacity(32);
    req.extend_from_slice(&[VERSION, command, 0x00]);
    target.encode(&mut req)?;
    io.write_all(&req).await?;
    io.flush().await?;

    let mut hdr = [0u8; 3];
    io.read_exact(&mut hdr).await?;
    if hdr[0] != VERSION {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "SOCKS5 reply version mismatch",
        ));
    }
    if hdr[1] != 0x00 {
        return Err(io::Error::other(format!("SOCKS5 error code: {}", hdr[1])));
    }
    SocksAddr::read_async(io).await
}

/// Performs an async SOCKS5 server handshake, verifying optional credentials and replying with `bind_addr`.
/// Returns `(target_addr, command, authenticated_user)`.
pub async fn server_handshake<IO: AsyncRead + AsyncWrite + Unpin>(
    io: &mut IO,
    bind_addr: SocketAddr,
    auth: Option<&AuthStore>,
) -> io::Result<(SocksAddr, u8, Option<String>)> {
    let mut greeting = [0u8; 2];
    io.read_exact(&mut greeting).await?;
    if greeting[0] != VERSION {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "SOCKS5 version mismatch",
        ));
    }
    let nmethods = usize::from(greeting[1]);
    let mut methods = vec![0u8; nmethods];
    io.read_exact(&mut methods).await?;

    let mut authed_user = None;
    // An empty configured store disables authentication, just like an absent authenticator.
    let auth = auth.filter(|store| !store.is_empty());
    let client_only_userpass = nmethods == 1 && methods[0] == 0x02;

    if auth.is_some() || client_only_userpass {
        // Match mihomo by selecting password authentication when the listener requires it.
        io.write_all(&[VERSION, 0x02]).await?;

        let mut hdr = [0u8; 2];
        io.read_exact(&mut hdr).await?;
        let ulen = usize::from(hdr[1]);
        if ulen == 0 {
            let _ = io.write_all(&[0x01, 0x01]).await;
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "SOCKS5 empty username",
            ));
        }
        let mut ubuf = vec![0u8; ulen];
        io.read_exact(&mut ubuf).await?;
        let username = String::from_utf8_lossy(&ubuf).into_owned();

        let mut plen_buf = [0u8; 1];
        io.read_exact(&mut plen_buf).await?;
        let plen = usize::from(plen_buf[0]);
        if plen == 0 {
            let _ = io.write_all(&[0x01, 0x01]).await;
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "SOCKS5 empty password",
            ));
        }
        let mut pbuf = vec![0u8; plen];
        io.read_exact(&mut pbuf).await?;
        let password = String::from_utf8_lossy(&pbuf).into_owned();

        if let Some(store) = auth
            && !store.verify(&username, &password)
        {
            let _ = io.write_all(&[0x01, 0x01]).await;
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "SOCKS5 auth failed",
            ));
        }
        io.write_all(&[0x01, 0x00]).await?;
        authed_user = Some(username);
    } else {
        io.write_all(&[VERSION, 0x00]).await?;
    }

    let mut req_hdr = [0u8; 3];
    io.read_exact(&mut req_hdr).await?;
    if req_hdr[0] != VERSION {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "SOCKS5 request version mismatch",
        ));
    }
    let cmd = req_hdr[1];
    let target = SocksAddr::read_async(io).await?;

    if cmd != CMD_CONNECT && cmd != CMD_UDP_ASSOCIATE {
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            format!("SOCKS5 command {cmd:#x} not supported"),
        ));
    }

    let mut reply = Vec::with_capacity(32);
    reply.extend_from_slice(&[VERSION, 0x00, 0x00]);
    SocksAddr::from_socket_addr(bind_addr).encode(&mut reply)?;
    io.write_all(&reply).await?;
    io.flush().await?;

    Ok((target, cmd, authed_user))
}

/// Encodes a SOCKS5 UDP relay datagram (`RSV(2)=0 + FRAG(1)=0 + ATYP + DST.ADDR + DST.PORT + DATA`).
pub fn encode_udp_packet(target: &SocksAddr, payload: &[u8]) -> io::Result<Vec<u8>> {
    let mut out = Vec::with_capacity(3 + 32 + payload.len());
    out.extend_from_slice(&[0x00, 0x00, 0x00]);
    target.encode(&mut out)?;
    out.extend_from_slice(payload);
    Ok(out)
}

/// Decodes a SOCKS5 UDP relay datagram, returning `(target_addr, payload_slice)`.
pub fn decode_udp_packet(pkt: &[u8]) -> io::Result<(SocksAddr, &[u8])> {
    if pkt.len() < 4 {
        return Err(io::Error::new(
            io::ErrorKind::UnexpectedEof,
            "SOCKS5 UDP packet too short",
        ));
    }
    if pkt[..2] != [0, 0] {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "SOCKS5 UDP reserved bytes must be zero",
        ));
    }
    if pkt[2] != 0x00 {
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "SOCKS5 UDP fragmentation is not supported",
        ));
    }
    let (addr, consumed) = SocksAddr::decode_slice(&pkt[3..])?;
    Ok((addr, &pkt[3 + consumed..]))
}

#[cfg(test)]
mod tests {
    use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};

    use mahoro_net::auth::AuthStore;

    use super::{
        CMD_CONNECT, Socks5User, SocksAddr, client_handshake, decode_udp_packet, encode_udp_packet,
        server_handshake,
    };

    #[test]
    fn routing_accepts_numeric_domains_without_changing_the_wire_address() {
        for (literal, expected) in [
            ("198.18.0.4", "198.18.0.4:443"),
            ("::ffff:198.18.0.4", "198.18.0.4:443"),
            ("fd00:198:18::4", "[fd00:198:18::4]:443"),
        ] {
            let addr = SocksAddr::Domain(literal.into(), 443);
            assert_eq!(addr.routing_address(), Some(expected.parse().unwrap()));
            assert!(addr.to_socket_addr().is_none());
            assert_eq!(addr.to_bytes().unwrap()[0], 3);
        }
        assert!(
            SocksAddr::Domain("example.test".into(), 80)
                .routing_address()
                .is_none()
        );
    }

    #[test]
    fn addr_and_udp_packet_roundtrip() {
        for addr in [
            SocksAddr::Ipv4(Ipv4Addr::new(1, 2, 3, 4), 443),
            SocksAddr::Ipv6("2001:db8::1".parse::<Ipv6Addr>().unwrap(), 8443),
            SocksAddr::Domain("example.com".to_string(), 80),
        ] {
            let encoded = addr.to_bytes().unwrap();
            let (decoded, used) = SocksAddr::decode_slice(&encoded).unwrap();
            assert_eq!(decoded, addr);
            assert_eq!(used, encoded.len());

            let pkt = encode_udp_packet(&addr, b"hello udp").unwrap();
            let (pkt_addr, payload) = decode_udp_packet(&pkt).unwrap();
            assert_eq!(pkt_addr, addr);
            assert_eq!(payload, b"hello udp");
        }
    }

    #[tokio::test]
    async fn client_server_handshake_with_auth_succeeds() {
        let (mut client, mut server) = tokio::io::duplex(1024);
        let auth = AuthStore::from_entries(["alice:secret"]);
        let bind: SocketAddr = "127.0.0.1:1080".parse().unwrap();
        let target = SocksAddr::Domain("github.com".to_string(), 443);

        let srv =
            tokio::spawn(async move { server_handshake(&mut server, bind, Some(&auth)).await });
        let user = Socks5User {
            username: "alice".to_string(),
            password: "secret".to_string(),
        };
        let bnd = client_handshake(&mut client, &target, CMD_CONNECT, Some(&user))
            .await
            .unwrap();
        assert_eq!(bnd, SocksAddr::from_socket_addr(bind));

        let (got_target, got_cmd, got_user) = srv.await.unwrap().unwrap();
        assert_eq!(got_target, target);
        assert_eq!(got_cmd, CMD_CONNECT);
        assert_eq!(got_user.as_deref(), Some("alice"));
    }
}
