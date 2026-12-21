pub fn bin() -> &'static str {
    env!("CARGO_BIN_EXE_mahoro")
}

#[cfg(all(feature = "mitm", unix))]
pub use unix_helpers::*;

#[cfg(all(feature = "mitm", unix))]
mod unix_helpers {
    use std::collections::HashMap;
    use std::io::{self, Read as _};
    use std::net::Ipv4Addr;
    use std::path::Path;
    use std::process::{Child, Command, Stdio};
    use std::sync::Arc;
    use std::time::{Duration, Instant};

    use mahoro_tls::ca::{build_root_store, default_crypto_provider};
    use rustls::ClientConfig;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpStream;
    use tokio_rustls::TlsConnector;

    use super::bin;

    pub struct ChildGuard(pub Child);

    impl Drop for ChildGuard {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }

    pub fn reserve_tcp_port() -> u16 {
        let probe = std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        probe.local_addr().unwrap().port()
    }

    pub fn spawn_daemon_with_logs(
        home: &Path,
        cfg_path: &Path,
    ) -> (ChildGuard, tokio::sync::watch::Receiver<String>) {
        let mut child = Command::new(bin())
            .args(["-d"])
            .arg(home)
            .arg("-f")
            .arg(cfg_path)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn mahoro daemon");
        let mut stdout = child.stdout.take().unwrap();
        let (log_tx, log_rx) = tokio::sync::watch::channel(String::new());
        std::thread::spawn(move || {
            let mut buf = String::new();
            let mut chunk = [0u8; 4096];
            while let Ok(n) = stdout.read(&mut chunk) {
                if n == 0 {
                    break;
                }
                buf.push_str(&String::from_utf8_lossy(&chunk[..n]));
                let _ = log_tx.send(buf.clone());
            }
        });
        (ChildGuard(child), log_rx)
    }

    pub async fn wait_ports_ready(ports: &[u16], log_rx: &tokio::sync::watch::Receiver<String>) {
        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            let mut all_ready = true;
            for &port in ports {
                if TcpStream::connect((Ipv4Addr::LOCALHOST, port))
                    .await
                    .is_err()
                {
                    all_ready = false;
                    break;
                }
            }
            if all_ready {
                return;
            }
            assert!(
                Instant::now() < deadline,
                "mahoro ports {ports:?} did not become ready; logs:\n{}",
                *log_rx.borrow()
            );
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    }

    pub fn parse_http_response(raw: &[u8]) -> io::Result<(u16, HashMap<String, String>, Vec<u8>)> {
        let split = raw
            .windows(4)
            .position(|w| w == b"\r\n\r\n")
            .ok_or_else(|| io::Error::other("missing HTTP response header delimiter"))?;
        let head = std::str::from_utf8(&raw[..split]).map_err(io::Error::other)?;
        let mut lines = head.lines();
        let status: u16 = lines
            .next()
            .unwrap()
            .split_whitespace()
            .nth(1)
            .unwrap()
            .parse()
            .unwrap();
        let mut headers = HashMap::new();
        for line in lines {
            if let Some((k, v)) = line.split_once(':') {
                headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_owned());
            }
        }
        let body = raw[split + 4..].to_vec();
        Ok((status, headers, body))
    }

    pub async fn ctrl_request(
        port: u16,
        method: &str,
        path: &str,
        auth: Option<&str>,
        body: Option<&[u8]>,
    ) -> (u16, HashMap<String, String>, Vec<u8>) {
        let mut stream = TcpStream::connect((Ipv4Addr::LOCALHOST, port))
            .await
            .expect("connect controller");
        let mut req =
            format!("{method} {path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\n");
        if let Some(auth) = auth {
            req.push_str(&format!("Authorization: {auth}\r\n"));
        }
        if let Some(body) = body {
            req.push_str("Content-Type: application/json\r\n");
            req.push_str(&format!("Content-Length: {}\r\n", body.len()));
        }
        req.push_str("\r\n");
        stream.write_all(req.as_bytes()).await.unwrap();
        if let Some(body) = body {
            stream.write_all(body).await.unwrap();
        }
        stream.flush().await.unwrap();

        let mut raw = Vec::new();
        stream.read_to_end(&mut raw).await.unwrap();
        let (status, headers, body_bytes) =
            parse_http_response(&raw).expect("HTTP response header delimiter");
        let decoded = if headers
            .get("transfer-encoding")
            .is_some_and(|v| v.to_ascii_lowercase().contains("chunked"))
        {
            let mut out = Vec::new();
            let mut rest = body_bytes.as_slice();
            while let Some(pos) = rest.windows(2).position(|w| w == b"\r\n") {
                let len_str = std::str::from_utf8(&rest[..pos]).unwrap().trim();
                let len = usize::from_str_radix(len_str.split(';').next().unwrap(), 16).unwrap();
                rest = &rest[pos + 2..];
                if len == 0 {
                    break;
                }
                out.extend_from_slice(&rest[..len]);
                rest = &rest[len + 2..];
            }
            out
        } else {
            body_bytes
        };
        (status, headers, decoded)
    }

    pub async fn http_connect_tunnel(
        proxy_port: u16,
        host: &str,
        port: u16,
    ) -> io::Result<TcpStream> {
        let mut stream = TcpStream::connect((Ipv4Addr::LOCALHOST, proxy_port)).await?;
        let req = format!("CONNECT {host}:{port} HTTP/1.1\r\nHost: {host}:{port}\r\n\r\n");
        stream.write_all(req.as_bytes()).await?;
        let mut head = Vec::new();
        let mut byte = [0u8; 1];
        while !head.ends_with(b"\r\n\r\n") {
            if stream.read_exact(&mut byte).await.is_err() {
                break;
            }
            head.push(byte[0]);
            assert!(head.len() < 4096, "CONNECT response header too large");
        }
        let head_str = String::from_utf8_lossy(&head);
        assert!(
            head_str.starts_with("HTTP/1.1 200"),
            "unexpected CONNECT response: {head_str:?}"
        );
        Ok(stream)
    }

    pub fn build_tls_connector(
        trusted_ca_pem: &str,
        skip_system_roots: bool,
        alpn_http1: bool,
    ) -> TlsConnector {
        let roots = build_root_store(skip_system_roots, &[trusted_ca_pem.to_owned()]).unwrap();
        let mut cfg = ClientConfig::builder_with_provider(default_crypto_provider())
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth();
        if alpn_http1 {
            cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
        }
        TlsConnector::from(Arc::new(cfg))
    }
}
