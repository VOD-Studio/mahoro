use std::collections::HashSet;
use std::io;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use futures_util::stream::{FuturesUnordered, StreamExt};
use hickory_proto::op::{Message, MessageType, OpCode, Query, ResponseCode};
use hickory_proto::rr::Name;
use mahoro_dns::upstream::FramedDnsQuery;
use tailscale::{DnsConfig, DnsResolver};

use super::{RunningDevice, doh, tailnet_ip, unsupported};

const MAX_UDP_DNS_RESPONSE: usize = 4095;
const FORWARD_TIMEOUT: Duration = Duration::from_secs(5);

impl RunningDevice {
    pub(super) async fn forward_dns(
        self: &Arc<Self>,
        config: &DnsConfig,
        request: &Message,
        question: &Query,
    ) -> io::Result<Message> {
        // Only an absent route falls through to the configured global resolvers.
        // Explicit empty routes and unsupported transports remain authoritative.
        let resolvers = split_resolvers(config, question.name()).unwrap_or(Resolvers {
            plain: &config.resolvers,
            doh: &config.doh_resolvers,
        });
        if resolvers.is_empty() {
            return Err(unsupported("no configured Tailscale DNS resolver"));
        }

        // LocalBackend.QueryDNS creates a fresh recursive query and treats it as TCP input.
        let mut query = Message::new(1, MessageType::Query, OpCode::Query);
        query.metadata.recursion_desired = true;
        query.add_query(question.clone());
        let wire = query.to_vec().map_err(io::Error::other)?;
        let mut attempts = resolvers
            .attempts()
            .into_iter()
            .map(|resolver| self.query_resolver(resolver, &query, &wire))
            .collect::<FuturesUnordered<_>>();
        let mut response = tokio::time::timeout(FORWARD_TIMEOUT, async {
            let mut error = io::Error::other("Tailscale DNS had no answer");
            while let Some(result) = attempts.next().await {
                match result {
                    Ok(response) => return Ok(response),
                    Err(failure) => error = failure,
                }
            }
            Err(error)
        })
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "Tailscale DNS timed out"))??;
        response.metadata.id = request.metadata.id;
        // Go accepts an HTTP 200 DNS message in the resolver race, including
        // REFUSED and SERVFAIL. Apply the caller's error policy after it wins.
        check_server_result(response)
    }

    pub(super) async fn resolver_uses_overlay(&self, address: SocketAddr) -> io::Result<bool> {
        if address.port() == 0 || address.ip().is_unspecified() {
            return Err(unsupported("invalid Tailscale DNS resolver address"));
        }
        // Tailnet resolvers must use the authenticated overlay. A separate system
        // connection is only valid for non-overlay addresses advertised by control.
        let overlay = tailnet_ip(address.ip());
        if overlay
            && self
                .device()
                .peer_by_tailnet_ip(address.ip())
                .await
                .map_err(io::Error::other)?
                .is_none()
        {
            return Err(unsupported("Tailscale DNS resolver is not a tailnet peer"));
        }
        Ok(overlay)
    }

    async fn query_resolver(
        self: &Arc<Self>,
        resolver: Attempt,
        query: &Message,
        wire: &[u8],
    ) -> io::Result<Message> {
        let (address, delay) = match resolver {
            Attempt::Doh(url) => {
                return validate_response(query, self.doh.exchange(self, &url, wire).await?);
            }
            Attempt::Plain(address, delay) => (address, delay),
        };
        if !delay.is_zero() {
            tokio::time::sleep(delay).await;
        }
        let overlay = self.resolver_uses_overlay(address).await?;
        let udp = self.query_udp(address, overlay, query, wire);
        let tcp = async {
            let framed = FramedDnsQuery::new(wire).map_err(io::Error::other)?;
            let response = if overlay {
                let mut stream = self
                    .device()
                    .tcp_connect(address)
                    .await
                    .map_err(io::Error::other)?;
                framed.exchange(&mut stream).await
            } else {
                let mut stream = tokio::net::TcpStream::connect(address).await?;
                framed.exchange(&mut stream).await
            }
            .map_err(io::Error::other)?;
            check_server_result(validate_response(query, response)?)
        };
        tokio::pin!(udp, tcp);
        tokio::select! {
            udp = &mut udp => match udp {
                Ok(response) if !response.metadata.truncation => Ok(response),
                Ok(truncated) => tcp.await.or(Ok(truncated)),
                Err(_) => tcp.await,
            },
            tcp = &mut tcp => match tcp {
                Ok(response) => Ok(response),
                Err(_) => udp.await,
            },
        }
    }

    async fn query_udp(
        self: &Arc<Self>,
        address: SocketAddr,
        overlay: bool,
        query: &Message,
        wire: &[u8],
    ) -> io::Result<Message> {
        let mut buffer = [0; MAX_UDP_DNS_RESPONSE + 1];
        let count = if overlay {
            let transport = self.open_udp(address.ip()).await?;
            let socket = &transport.socket;
            socket
                .send_to(address, wire)
                .await
                .map_err(io::Error::other)?;
            loop {
                let (source, count) = socket
                    .recv_from(&mut buffer)
                    .await
                    .map_err(io::Error::other)?;
                if source == address {
                    break count;
                }
            }
        } else {
            let bind = if address.is_ipv4() {
                "0.0.0.0:0"
            } else {
                "[::]:0"
            };
            let socket = tokio::net::UdpSocket::bind(bind).await?;
            socket.connect(address).await?;
            socket.send(wire).await?;
            socket.recv(&mut buffer).await?
        };
        if count > MAX_UDP_DNS_RESPONSE {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "oversize Tailscale DNS datagram",
            ));
        }
        check_server_result(validate_response(
            query,
            Message::from_vec(&buffer[..count]).map_err(io::Error::other)?,
        )?)
    }
}

enum Attempt {
    Doh(String),
    Plain(SocketAddr, Duration),
}

pub(super) struct Resolvers<'a> {
    plain: &'a [DnsResolver],
    doh: &'a [String],
}

impl Resolvers<'_> {
    pub(super) fn is_empty(&self) -> bool {
        self.plain.is_empty() && self.doh.is_empty()
    }

    fn attempts(&self) -> Vec<Attempt> {
        let mut attempts: Vec<_> = self.doh.iter().cloned().map(Attempt::Doh).collect();
        let mut encrypted = HashSet::new();
        let mut families = HashSet::new();
        for resolver in self.plain {
            let address = resolver.udp_addr();
            let mut delay = Duration::ZERO;
            if let Some((url, exclusive)) = doh::upgrade(address.ip()) {
                if encrypted.insert(url.clone()) {
                    attempts.push(Attempt::Doh(url.clone()));
                }
                if exclusive {
                    continue;
                }
                // The reference gives known encrypted resolvers 500 ms before
                // trying port 53, plus 200 ms for each family's backup address.
                delay = if families.insert((url, address.is_ipv4())) {
                    Duration::from_millis(500)
                } else {
                    Duration::from_millis(700)
                };
            }
            attempts.push(Attempt::Plain(address, delay));
        }
        attempts
    }
}

pub(super) fn split_resolvers<'a>(config: &'a DnsConfig, name: &Name) -> Option<Resolvers<'a>> {
    let mut suffix = name.to_lowercase();
    while !suffix.is_root() {
        let domain = suffix.to_ascii();
        let domain = domain.trim_end_matches('.');
        if let Some(resolvers) = config.routes.get(domain) {
            return Some(Resolvers {
                plain: resolvers,
                doh: config.doh_routes.get(domain).map_or(&[], Vec::as_slice),
            });
        }
        suffix = suffix.base_name();
    }
    None
}

fn validate_response(query: &Message, response: Message) -> io::Result<Message> {
    if response.metadata.message_type != MessageType::Response
        || response.metadata.op_code != OpCode::Query
        || response.metadata.id != query.metadata.id
        || response.queries != query.queries
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "unexpected Tailscale DNS response",
        ));
    }
    Ok(response)
}

fn check_server_result(response: Message) -> io::Result<Message> {
    match response.metadata.response_code {
        ResponseCode::ServFail | ResponseCode::Refused => Err(io::Error::other(format!(
            "Tailscale DNS peer returned {}",
            response.metadata.response_code
        ))),
        _ => Ok(response),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn empty_split_routes_block_global_fallback_only_for_matching_labels() {
        let mut config = DnsConfig::default();
        config.routes.insert("corp.example".into(), Vec::new());
        for name in ["Corp.Example.", "host.Corp.Example."] {
            let query = Name::from_ascii(name).unwrap();
            assert!(split_resolvers(&config, &query).unwrap().is_empty());
        }
        for name in ["uncorp.example.", "example.", "corp.example.net."] {
            let query = Name::from_ascii(name).unwrap();
            assert!(split_resolvers(&config, &query).is_none());
        }
    }
}
