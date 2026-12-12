use std::io;
use std::sync::{Arc, Weak};

use mahoro_net::tcp_brutal::BrutalSocket;

#[derive(Clone)]
pub(super) enum Carrier {
    Disabled,
    Socket(Weak<BrutalSocket>),
    Failed(Arc<str>),
    Nested {
        outer: &'static str,
        top: &'static str,
    },
}

impl Carrier {
    pub(super) fn from_capture(capture: Option<&io::Result<Arc<BrutalSocket>>>) -> Self {
        match capture {
            None => Self::Disabled,
            Some(Ok(socket)) => Self::Socket(Arc::downgrade(socket)),
            Some(Err(error)) => Self::Failed(Arc::from(error.to_string())),
        }
    }

    pub(super) fn nested(outer: &'static str, top: &'static str) -> Self {
        Self::Nested { outer, top }
    }

    pub(super) fn grpc() -> Self {
        Self::nested("*gun.h2ConnWrapper", "*gun.Conn")
    }

    pub(super) fn vless_grpc() -> Self {
        Self::nested("*sing_vless.serverConn", "*gun.Conn")
    }

    pub(super) fn vless_xhttp() -> Self {
        Self::nested("*sing_vless.serverConn", "*xhttp.Conn")
    }

    pub(super) fn configure(&self, rate: u64, padded: bool) -> Result<(), String> {
        match self {
            Self::Socket(socket) => socket
                .upgrade()
                .ok_or_else(|| "TCP socket is closed".to_owned())?
                .configure(rate),
            Self::Failed(error) => Err(error.to_string()),
            Self::Disabled => Err("TCP socket is unavailable".to_owned()),
            Self::Nested { outer, top } => {
                // Match the stream types reported by the Go counterpart on the wire.
                let outer = if padded { "*mux.paddingConn" } else { outer };
                Err(format!(
                    "brutal: nested multiplexing is not supported: cannot convert {outer} to syscall.Conn, final type: {top}"
                ))
            }
        }
    }
}
