//! The target is fixed by the trusted base. No URL parsing, environment
//! proxies, redirects, discovery, retries or temporary configuration files.

use std::collections::BTreeMap;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::time::Duration;

use mahoro_core::config::RawConfig;

use super::{MAX_BYTES, Result};

pub(super) fn request(payload: &str) -> Result<Vec<u8>> {
    let body = serde_json::to_vec(&BTreeMap::from([("payload", payload)]))
        .map_err(|_| "cannot encode Controller request")?;
    if body.len() > MAX_BYTES {
        return Err("composed request exceeds the 2 MiB Controller limit".into());
    }
    Ok(body)
}

pub(super) struct Target {
    address: SocketAddr,
    secret: String,
}

impl Target {
    pub(super) fn from_base(raw: &RawConfig) -> Result<Self> {
        let address = raw
            .external_controller
            .parse::<SocketAddr>()
            .ok()
            .filter(|addr| addr.ip().is_loopback() && addr.port() != 0)
            .ok_or("apply requires a loopback IP:port in base external-controller")?;
        if raw.secret.is_empty() || !raw.secret.bytes().all(|b| b.is_ascii_graphic()) {
            return Err(
                "apply requires a non-empty printable ASCII base secret without spaces".into(),
            );
        }
        Ok(Self {
            address,
            secret: raw.secret.clone(),
        })
    }

    pub(super) fn reload(&self, body: &[u8]) -> Result<()> {
        let mut stream = TcpStream::connect_timeout(&self.address, Duration::from_secs(5))
            .map_err(|_| "cannot connect to local Controller")?;
        stream
            .set_write_timeout(Some(Duration::from_secs(10)))
            .and_then(|()| stream.set_read_timeout(Some(Duration::from_secs(120))))
            .map_err(|_| "cannot configure Controller connection")?;
        const UNKNOWN: &str =
            "Controller reply lost or invalid; check active config before retrying";
        write!(
            stream,
            "PUT /configs HTTP/1.1\r\nHost: {}\r\nAuthorization: Bearer {}\r\n\
             Content-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            self.address,
            self.secret,
            body.len()
        )
        .and_then(|()| stream.write_all(body))
        .map_err(|_| UNKNOWN)?;
        // The Controller returns 204 after publishing the generation. Its body
        // on errors may contain private material; do not echo or log it.
        let mut status = String::new();
        BufReader::new(stream)
            .take(1024)
            .read_line(&mut status)
            .map_err(|_| UNKNOWN)?;
        let line = status.strip_suffix("\r\n").ok_or(UNKNOWN)?;
        let mut parts = line.split(' ');
        if !matches!(parts.next(), Some("HTTP/1.1" | "HTTP/1.0")) {
            return Err(UNKNOWN.into());
        }
        match parts.next() {
            Some("204") => Ok(()),
            Some("401" | "403") => Err("Controller authorization failed".into()),
            Some("400" | "413") => Err("Controller rejected the composed profile".into()),
            _ => Err(UNKNOWN.into()),
        }
    }
}
