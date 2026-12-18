#![cfg(all(unix, feature = "embed"))]

use std::io;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use mahoro_core::config::parse_and_validate;
use mahoro_core::tunnel::Tunnel;
use mahoro_net::dialer::set_socket_protector;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

#[tokio::test]
async fn geodata_before_tunnel_protects_every_redirect_before_connect() {
    let home = tempfile::tempdir().unwrap();
    let first = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let target = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let config = parse_and_validate(
        format!(
            "geox-url:\n  geosite: http://{}/first\nrules:\n  - GEOSITE,cn,DIRECT\n",
            first.local_addr().unwrap()
        )
        .as_bytes(),
    )
    .unwrap();
    let calls = Arc::new(AtomicUsize::new(0));
    let seen = calls.clone();
    set_socket_protector(Some(Arc::new(move |_| {
        if seen.fetch_add(1, Ordering::Relaxed) == 0 {
            Ok(())
        } else {
            Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "redirect refused",
            ))
        }
    })));
    let redirect = async {
        let (mut stream, _) = first.accept().await.unwrap();
        let mut buf = [0; 1024];
        assert_ne!(stream.read(&mut buf).await.unwrap(), 0);
        let reply = format!(
            "HTTP/1.1 302 Found\r\nLocation: http://{}/second\r\nContent-Length: 0\r\n\r\n",
            target.local_addr().unwrap()
        );
        stream.write_all(reply.as_bytes()).await.unwrap();
    };
    let (result, ()) = tokio::time::timeout(Duration::from_secs(3), async {
        tokio::select! {
            result = async { tokio::join!(Tunnel::prepare_geodata(&config, home.path()), redirect) } => result,
            _ = target.accept() => panic!("redirect connected without protection"),
        }
    })
    .await
    .unwrap();
    let error = result.unwrap_err();
    assert!(error.contains("redirect refused"), "{error}");
    assert_eq!(calls.load(Ordering::Relaxed), 2);
    assert!(home.path().read_dir().unwrap().next().is_none());
}
