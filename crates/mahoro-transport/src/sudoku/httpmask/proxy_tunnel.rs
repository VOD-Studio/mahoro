//! Proxy handshakes for a connected HTTPMask carrier.

use std::io;
use std::net::IpAddr;
use std::time::Duration;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader};

use crate::http_connect::read_response;
use crate::socks5::{ATYP_DOMAIN, ATYP_IPV4, ATYP_IPV6, CMD_CONNECT, SocksAddr, VERSION};

use super::authority::{http1_host, punycode_host};
use super::http::invalid_http;

const CONNECT_TIMEOUT: Duration = Duration::from_secs(60);

/// Encode proxy URL user information for an HTTP Proxy-Authorization header.
pub fn basic_authorization(username: &[u8], password: &[u8]) -> String {
    let mut credentials = Vec::with_capacity(username.len() + password.len() + 1);
    credentials.extend_from_slice(username);
    credentials.push(b':');
    credentials.extend_from_slice(password);
    let mut value = String::from("Basic ");
    STANDARD.encode_string(credentials, &mut value);
    value
}

/// Open an HTTPS destination through an HTTP proxy on the connected carrier.
pub async fn connect_http<IO: AsyncRead + AsyncWrite + Unpin>(
    mut io: IO,
    authority: &str,
    credentials: Option<(&[u8], &[u8])>,
) -> io::Result<IO> {
    if authority.is_empty()
        || authority
            .bytes()
            .any(|byte| byte.is_ascii_control() || byte == b' ')
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid HTTP proxy CONNECT authority",
        ));
    }
    let normalized = punycode_host(authority)?;
    let host = http1_host(&normalized).unwrap_or_default();
    let mut request = format!(
        "CONNECT {authority} HTTP/1.1\r\nHost: {host}\r\nUser-Agent: Go-http-client/1.1\r\n"
    );
    if let Some((username, password)) = credentials {
        request.push_str("Proxy-Authorization: ");
        request.push_str(&basic_authorization(username, password));
        request.push_str("\r\n");
    }
    request.push_str("\r\n");

    tokio::time::timeout(CONNECT_TIMEOUT, async {
        io.write_all(request.as_bytes()).await?;
        io.flush().await?;
        // Go discards the reader's read-ahead before starting TLS to the destination.
        let mut reader = BufReader::with_capacity(4096, &mut io);
        let response = read_response(&mut reader).await?;
        if response.status_code != 200 {
            return Err(io::Error::other(
                response
                    .reason
                    .unwrap_or_else(|| "unknown status code".to_owned()),
            ));
        }
        Ok(())
    })
    .await
    .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "HTTP proxy CONNECT timed out"))??;
    Ok(io)
}

/// Ask SOCKS5 or SOCKS5h to connect to the logical destination without local DNS.
pub async fn connect_socks5<IO: AsyncRead + AsyncWrite + Unpin>(
    mut io: IO,
    host: &str,
    port: u16,
    credentials: Option<(&[u8], &[u8])>,
) -> io::Result<IO> {
    if port == 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "SOCKS5 destination port is out of range",
        ));
    }
    let methods: &[u8] = if credentials.is_some() {
        &[VERSION, 2, 0, 2]
    } else {
        &[VERSION, 1, 0]
    };
    io.write_all(methods).await?;
    io.flush().await?;
    let mut response = [0; 2];
    io.read_exact(&mut response).await?;
    check_socks_version(response[0])?;
    if response[1] == 0xff {
        return Err(auth_error("no acceptable authentication methods"));
    }
    if let Some(credentials) = credentials {
        match response[1] {
            0 => {}
            2 => authenticate(&mut io, credentials).await?,
            method => {
                return Err(auth_error(format!(
                    "unsupported authentication method {method}"
                )));
            }
        }
    }

    let mut request = vec![VERSION, CMD_CONNECT, 0];
    let target = match host.parse::<IpAddr>().map(|ip| ip.to_canonical()) {
        Ok(IpAddr::V4(ip)) => SocksAddr::Ipv4(ip, port),
        Ok(IpAddr::V6(ip)) => SocksAddr::Ipv6(ip, port),
        Err(_) => SocksAddr::Domain(host.to_owned(), port),
    };
    target.encode(&mut request)?;
    io.write_all(&request).await?;
    io.flush().await?;
    consume_socks_reply(&mut io).await?;
    Ok(io)
}

async fn authenticate(
    io: &mut (impl AsyncRead + AsyncWrite + Unpin),
    (username, password): (&[u8], &[u8]),
) -> io::Result<()> {
    let (Ok(username_len), Ok(password_len)) =
        (u8::try_from(username.len()), u8::try_from(password.len()))
    else {
        return Err(auth_error("invalid username/password"));
    };
    if username_len == 0 {
        return Err(auth_error("invalid username/password"));
    }
    let mut request = Vec::with_capacity(username.len() + password.len() + 3);
    request.extend_from_slice(&[1, username_len]);
    request.extend_from_slice(username);
    request.push(password_len);
    request.extend_from_slice(password);
    io.write_all(&request).await?;
    io.flush().await?;

    let mut response = [0; 2];
    io.read_exact(&mut response).await?;
    match response {
        [1, 0] => Ok(()),
        [1, _] => Err(auth_error("username/password authentication failed")),
        _ => Err(auth_error("invalid username/password version")),
    }
}

async fn consume_socks_reply(io: &mut (impl AsyncRead + Unpin)) -> io::Result<()> {
    let mut header = [0; 4];
    io.read_exact(&mut header).await?;
    check_socks_version(header[0])?;
    if header[1] != 0 {
        let reason = match header[1] {
            1 => "general SOCKS server failure",
            2 => "connection not allowed by ruleset",
            3 => "network unreachable",
            4 => "host unreachable",
            5 => "connection refused",
            6 => "TTL expired",
            7 => "command not supported",
            8 => "address type not supported",
            code => {
                return Err(io::Error::other(format!(
                    "unknown error unknown code: {code}"
                )));
            }
        };
        return Err(io::Error::other(format!("unknown error {reason}")));
    }
    if header[2] != 0 {
        return Err(invalid_http("non-zero reserved field"));
    }
    let address_len = match header[3] {
        ATYP_IPV4 => 4,
        ATYP_IPV6 => 16,
        ATYP_DOMAIN => usize::from(io.read_u8().await?),
        atyp => return Err(invalid_http(format!("unknown address type {atyp}"))),
    };
    // The proxy's bind address is never used, and its name can contain arbitrary bytes.
    io.read_exact(&mut [0; 257][..address_len + 2]).await?;
    Ok(())
}

fn check_socks_version(version: u8) -> io::Result<()> {
    if version == VERSION {
        Ok(())
    } else {
        Err(invalid_http(format!(
            "unexpected protocol version {version}"
        )))
    }
}

fn auth_error(message: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::PermissionDenied, message.into())
}

#[cfg(test)]
mod tests;
