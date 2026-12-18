#![cfg(all(feature = "embed", any(target_os = "linux", target_os = "android")))]

use std::io;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};

use mahoro_net::dialer::{
    DialOptions, Dialer, TunDialMark, set_socket_protector, underlay_hooks_active,
};
use socket2::{Socket, Type};
use tokio::net::TcpListener;

#[tokio::test]
async fn protector_controls_udp_and_tcp_before_bind_or_connect() {
    assert!(mahoro_net::loopback::LoopbackDetector::from_environment().is_none());
    assert!(!underlay_hooks_active());
    let mark = TunDialMark::claim(73.try_into().unwrap()).unwrap();
    assert!(underlay_hooks_active());
    drop(mark);
    assert!(!underlay_hooks_active());
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let peer = listener.local_addr().unwrap();
    let local = "0.0.0.0:0".parse::<SocketAddr>().unwrap();
    let dialer = Dialer::new(DialOptions {
        interface_name: Some("missing-proxy0".to_owned()),
        ..DialOptions::default()
    });
    let seen = Arc::new(Mutex::new(Vec::new()));
    let observed = seen.clone();
    assert!(
        set_socket_protector(Some(Arc::new(move |fd| {
            let socket = Socket::from(fd.try_clone_to_owned()?);
            assert_eq!(socket.local_addr()?.as_socket().unwrap().port(), 0);
            assert!(socket.peer_addr().is_err());
            observed.lock().unwrap().push(socket.r#type()?);
            Ok(())
        })))
        .is_none()
    );
    assert!(underlay_hooks_active());
    let tcp = dialer.dial_tcp(peer, None).await.unwrap();
    let udp = dialer.bind_udp(local, None).unwrap();
    let connected = dialer.connect_udp(peer, None).await.unwrap();
    assert_ne!(udp.local_addr().unwrap().port(), 0);
    assert_eq!(connected.peer_addr().unwrap(), peer);
    assert_eq!(
        *seen.lock().unwrap(),
        [Type::STREAM, Type::DGRAM, Type::DGRAM]
    );
    drop(tcp);

    let old = set_socket_protector(Some(Arc::new(|_| {
        Err(io::ErrorKind::PermissionDenied.into())
    })));
    assert!(old.is_some());
    let tcp_error = dialer.dial_tcp(peer, None).await.err().unwrap();
    assert_eq!(tcp_error.kind(), io::ErrorKind::PermissionDenied);
    assert_eq!(
        dialer.bind_udp(local, None).unwrap_err().kind(),
        io::ErrorKind::PermissionDenied
    );
    // A host may unregister itself in the callback. Subsequent sockets use
    // the normal policy, including the missing interface in this fixture.
    set_socket_protector(Some(Arc::new(|_| {
        set_socket_protector(None);
        Ok(())
    })));
    assert!(dialer.bind_udp(local, None).is_ok());
    assert!(!underlay_hooks_active());
    assert!(dialer.bind_udp(local, None).is_err());
}
