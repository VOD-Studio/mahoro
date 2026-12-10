use std::io;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicU16, Ordering};
use std::time::Duration;

use mahoro_net::datagram_queue::{DatagramQueue, wildcard_addr};
use mahoro_net::dialer::DialOptions;
use mahoro_transport::hysteria::hopping::Ports;
use mahoro_transport::hysteria::udp::{PacketBatch, PacketCodec};
use quinn_jls::{Connection, Endpoint, EndpointConfig, TokioRuntime};
use tokio::sync::oneshot;
use tokio::time::sleep;

use super::super::{DirectDatagram, quic_socket::RoutedSocket};
use crate::adapter::{DatagramSocket, DialContext};

const MAX_INTERVAL: u64 = i64::MAX as u64 / 1_000_000_000;

#[derive(Clone)]
pub(super) struct Hopping {
    ports: Ports,
    start: u64,
    end: u64,
}

impl Hopping {
    pub(super) fn parse(ports: &str, interval: &str) -> Result<Option<Self>, String> {
        let ports = ports.trim();
        if ports.is_empty() || ports == "*" {
            return Ok(None);
        }
        let mut count = 0;
        let mut ranges = Vec::new();
        for segment in ports.split([',', '/']) {
            count += 1;
            if count > 28 {
                return Err(
                    "intRanges error, too many ranges to use, maximum support 28 ranges".to_owned(),
                );
            }
            if !segment.is_empty() {
                let (start, end) = range(segment)?;
                ranges.push((start as u16, end as u16));
            }
        }
        if ranges.is_empty() {
            return Ok(None);
        }
        let (start, end) = range(interval)?;
        let start = if start == 0 { 30 } else { start.max(5) };
        let end = end.max(start);
        if end > MAX_INTERVAL {
            return Err("invalid Hysteria 2 hop interval".to_owned());
        }
        Ok(Some(Self {
            ports: Ports::from_ranges(ranges).map_err(|error| error.to_string())?,
            start,
            end,
        }))
    }

    pub(super) fn logical_port(&self, configured: u16) -> u16 {
        self.ports.logical_port(configured)
    }

    fn next_interval(&self) -> Duration {
        Duration::from_nanos(rand::random_range(
            self.start * 1_000_000_000..=self.end * 1_000_000_000,
        ))
    }

    pub(super) async fn endpoint(
        &self,
        context: &DialContext,
        peer: SocketAddr,
        options: &DialOptions,
        codec: Option<PacketCodec>,
    ) -> io::Result<(Endpoint, oneshot::Sender<Connection>)> {
        let initial = self.ports.choose(peer);
        let socket: Box<dyn DatagramSocket> =
            if let Some(socket) = context.dial_datagram_via_proxy(initial).await? {
                socket
            } else {
                Box::new(DirectDatagram {
                    socket: context
                        .dialer
                        .bind_udp(wildcard_addr(peer), Some(options))?,
                    dual_stack: false,
                    _registration: None,
                })
            };
        let hopping = self.clone();
        let (start, ready) = oneshot::channel::<Connection>();
        let queue = DatagramQueue::with_driver(peer, 64, move |mut packets, incoming| async move {
            let port = AtomicU16::new(initial.port());
            let writer = async {
                let mut target = initial;
                let mut batch = PacketBatch::default();
                while let Some(packet) = packets.recv().await {
                    target.set_port(port.load(Ordering::Relaxed));
                    if let Some(codec) = &codec {
                        // Keep every fragment of one QUIC datagram on the same hopped port.
                        codec.encode(&packet, &mut batch)?;
                        while let Some(fragment) = batch.current() {
                            if socket.send_to(fragment, target).await? != fragment.len() {
                                return Err(io::ErrorKind::WriteZero.into());
                            }
                            batch.advance();
                        }
                    } else if socket.send_to(&packet, target).await? != packet.len() {
                        return Err(io::ErrorKind::WriteZero.into());
                    }
                }
                Ok::<_, io::Error>(())
            };
            let reader = async {
                let mut packet = vec![0; usize::from(u16::MAX)];
                let mut decoded = codec.as_ref().map(|_| vec![0; packet.len()]);
                loop {
                    let (len, sender) = socket.recv_from(&mut packet).await?;
                    if len == 0
                        || sender.ip().to_canonical() != peer.ip().to_canonical()
                        || !hopping.ports.contains(sender.port())
                    {
                        continue;
                    }
                    let wire = &mut packet[..len];
                    let payload =
                        if let Some((codec, decoded)) = codec.as_ref().zip(decoded.as_mut()) {
                            let Some(len) = codec.decode(wire, sender, decoded) else {
                                continue;
                            };
                            &decoded[..len]
                        } else {
                            wire
                        };
                    if incoming.send(Ok(payload.to_vec())).await.is_err() {
                        return Ok(());
                    }
                }
            };
            let timer = async {
                let Ok(connection) = ready.await else { return };
                loop {
                    tokio::select! {
                        _ = sleep(hopping.next_interval()) => {
                            port.store(hopping.ports.choose(peer).port(), Ordering::Relaxed);
                        }
                        _ = connection.closed() => return,
                    }
                }
            };
            let result = tokio::select! {
                result = writer => result,
                result = reader => result,
                () = timer => Ok(()),
            };
            if let Err(error) = result {
                let _ = incoming.send(Err(error)).await;
            }
        });
        let endpoint = Endpoint::new_with_abstract_socket(
            EndpointConfig::default(),
            None,
            Box::new(RoutedSocket::from_queue(queue, None)),
            Arc::new(TokioRuntime),
        )?;
        Ok((endpoint, start))
    }
}

fn range(text: &str) -> Result<(u64, u64), String> {
    let text = text.trim();
    if text.is_empty() {
        return Ok((0, 0));
    }
    let (first, last) = text.split_once('-').unwrap_or((text, text));
    let number = |value: &str| {
        let value = value.trim_matches(['[', ']', ' ']);
        if value.is_empty() || !value.bytes().all(|byte| byte.is_ascii_digit()) {
            return Err(format!("invalid range: {text}"));
        }
        value
            .parse::<u64>()
            .map_err(|_| format!("invalid range: {text}"))
    };
    let first = number(first)?;
    let last = number(last)?;
    Ok((first.min(last), first.max(last)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn matches_range_delimiters_and_interval_bounds() {
        let default = Hopping::parse("443/[95-90],,99", "").unwrap().unwrap();
        for port in [443, 90, 91, 95, 99] {
            assert!(default.ports.contains(port));
        }
        assert!(!default.ports.contains(96));
        assert_eq!(default.logical_port(0), 443);
        assert_eq!(default.next_interval(), Duration::from_secs(30));

        let range = Hopping::parse("443", "10-2").unwrap().unwrap();
        for _ in 0..10 {
            assert!(
                (Duration::from_secs(5)..=Duration::from_secs(10)).contains(&range.next_interval())
            );
        }
        assert!(Hopping::parse("*", "invalid").unwrap().is_none());
        assert!(Hopping::parse("443", "unparseable").is_err());
    }
}
