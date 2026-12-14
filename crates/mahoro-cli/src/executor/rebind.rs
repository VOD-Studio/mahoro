//! Winsock may report WSAEADDRINUSE just after an owned listener closes.
//! All listener changes run in one controller task. Keep its released TCP
//! addresses private to that change, including when Tokio migrates the task.
use std::cell::RefCell;
use std::collections::HashSet;
use std::io;
use std::net::SocketAddr;

use super::ListenerTransport;

tokio::task_local! {
    static RELEASED: RefCell<HashSet<SocketAddr>>;
}

pub(super) async fn track<F: Future>(change: F) -> F::Output {
    RELEASED.scope(RefCell::default(), change).await
}

pub(super) fn released(address: SocketAddr) {
    let _ = RELEASED.try_with(|ports| ports.borrow_mut().insert(address));
}

pub(super) fn retry<T>(
    address: SocketAddr,
    transport: ListenerTransport,
    result: &io::Result<T>,
) -> bool {
    transport == ListenerTransport::Tcp
        && RELEASED
            .try_with(|ports| ports.borrow_mut().remove(&address))
            .unwrap_or(false)
        && result
            .as_ref()
            .is_err_and(|error| error.kind() == io::ErrorKind::AddrInUse)
}

#[cfg(test)]
mod tests {
    use super::*;
    use ListenerTransport::{Tcp, Udp};

    #[tokio::test]
    async fn retry_once_for_exact_tcp_address_within_current_change() {
        let address = SocketAddr::from(([127, 0, 0, 1], 8000));
        let busy = Err::<(), _>(io::ErrorKind::AddrInUse.into());
        assert!(!retry(address, Tcp, &busy));
        track(async {
            assert!(!retry(address, Tcp, &busy));
            released(address);
            assert!(!retry(SocketAddr::from(([127, 0, 0, 2], 8000)), Tcp, &busy));
            assert!(!retry(address, Udp, &busy));
            assert!(retry(address, Tcp, &busy));
            assert!(!retry(address, Tcp, &busy));
            released(address);
            assert!(!retry(address, Tcp, &Ok(())));
            assert!(!retry(address, Tcp, &busy));
            released(address);
            assert!(!retry(
                address,
                Tcp,
                &Err::<(), _>(io::ErrorKind::PermissionDenied.into())
            ));
            released(address);
        })
        .await;
        track(async { assert!(!retry(address, Tcp, &busy)) }).await;
    }
}
