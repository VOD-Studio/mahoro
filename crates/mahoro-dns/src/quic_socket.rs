//! QUIC UDP endpoints for direct sockets and configured proxy routes.

use std::io::{self, IoSliceMut};
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, ready};
use std::time::Duration;

use mahoro_net::datagram_queue::{DatagramQueue, wildcard_addr};
use mahoro_net::dialer::Dialer;
use mahoro_tls::client::{TlsClient, TlsClientOptions};
use quinn::crypto::rustls::QuicClientConfig;
use quinn::udp::{RecvMeta, Transmit};
use quinn::{
    AsyncUdpSocket, ClientConfig, ConnectionError, Endpoint, EndpointConfig, TokioRuntime,
    TransportConfig, UdpPoller,
};
use tokio_util::sync::PollSender;

use crate::resolver::DnsError;
use crate::upstream::DnsDatagram;

pub(crate) fn retry_connection(error: ConnectionError) -> bool {
    match error {
        ConnectionError::TimedOut | ConnectionError::Reset | ConnectionError::LocallyClosed => true,
        ConnectionError::ApplicationClosed(close) => close.error_code.into_inner() == 0,
        ConnectionError::ConnectionClosed(close) => {
            close.error_code == quinn::TransportErrorCode::NO_ERROR
        }
        ConnectionError::TransportError(error) => error.code == quinn::TransportErrorCode::NO_ERROR,
        _ => false,
    }
}

#[derive(Debug, Clone, Hash, PartialEq, Eq)]
pub(crate) struct TlsUpstream {
    pub host: String,
    pub port: u16,
    pub security: QuicSecurity,
    pub route: Option<String>,
}

#[derive(Debug, Clone, Default, Hash, PartialEq, Eq)]
pub(crate) struct QuicSecurity {
    pub skip_cert_verify: bool,
    pub certificate_name: Option<String>,
}

impl TlsUpstream {
    pub fn client_config(
        &self,
        alpn: &str,
        tls: &TlsClientOptions,
        mut transport: TransportConfig,
    ) -> Result<ClientConfig, DnsError> {
        let mut tls = tls.clone();
        tls.alpn = vec![alpn.to_owned()];
        tls.skip_cert_verify |= self.security.skip_cert_verify;
        let crypto = TlsClient::rustls_config(&tls, self.security.certificate_name.as_deref())
            .map_err(|err| DnsError::ResolveFailed(err.to_string()))?;
        let crypto = QuicClientConfig::try_from(crypto)
            .map_err(|err| DnsError::ResolveFailed(err.to_string()))?;
        let mut config = ClientConfig::new(Arc::new(crypto));
        transport.keep_alive_interval(Some(Duration::from_secs(20)));
        config.transport_config(Arc::new(transport));
        Ok(config)
    }

    pub fn server_name<'a>(&'a self, tls: &'a TlsClientOptions) -> &'a str {
        tls.server_name
            .as_deref()
            .filter(|name| !name.is_empty())
            .unwrap_or(&self.host)
    }
}

pub(crate) fn direct_endpoint(dialer: &Dialer, peer: SocketAddr) -> io::Result<Endpoint> {
    let socket = dialer
        .bind_udp_for(wildcard_addr(peer), peer, None)?
        .into_std()?;
    Endpoint::new(
        EndpointConfig::default(),
        None,
        socket,
        Arc::new(TokioRuntime),
    )
}

pub(crate) fn routed_endpoint(socket: Box<dyn DnsDatagram>) -> io::Result<Endpoint> {
    Endpoint::new_with_abstract_socket(
        EndpointConfig::default(),
        None,
        Arc::new(RoutedUdpSocket(DatagramQueue::new(socket))),
        Arc::new(TokioRuntime),
    )
}

#[derive(Debug)]
struct RoutedUdpSocket(DatagramQueue);

impl AsyncUdpSocket for RoutedUdpSocket {
    fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn UdpPoller>> {
        Box::pin(RoutedUdpPoller(Mutex::new(PollSender::new(
            self.0.sender(),
        ))))
    }

    fn try_send(&self, transmit: &Transmit<'_>) -> io::Result<()> {
        if transmit.destination != self.0.peer() {
            return Err(io::Error::other("QUIC packet targets a different UDP peer"));
        }
        self.0.try_send(transmit.contents)
    }

    fn poll_recv(
        &self,
        cx: &mut Context<'_>,
        bufs: &mut [IoSliceMut<'_>],
        meta: &mut [RecvMeta],
    ) -> Poll<io::Result<usize>> {
        let len = ready!(self.0.poll_recv(cx, &mut bufs[0]))?;
        meta[0] = RecvMeta {
            addr: self.0.peer(),
            len,
            stride: len,
            ecn: None,
            dst_ip: None,
        };
        Poll::Ready(Ok(1))
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        Ok(wildcard_addr(self.0.peer()))
    }
}

#[derive(Debug)]
struct RoutedUdpPoller(Mutex<PollSender<Vec<u8>>>);

impl UdpPoller for RoutedUdpPoller {
    fn poll_writable(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let sender = self.0.get_mut().expect("QUIC UDP writer lock");
        ready!(sender.poll_reserve(cx)).map_err(|_| io::ErrorKind::BrokenPipe)?;
        // Release the capacity reservation so try_send can enqueue the datagram itself.
        sender.abort_send();
        Poll::Ready(Ok(()))
    }
}
