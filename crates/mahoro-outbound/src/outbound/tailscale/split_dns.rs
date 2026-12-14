use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use futures_util::stream::{FuturesUnordered, StreamExt};
use hickory_proto::op::{Message, MessageType, OpCode, Query, ResponseCode};
use hickory_proto::rr::Name;
use mahoro_dns::upstream::FramedDnsQuery;
use tailscale::{DnsConfig, DnsResolver};

use super::{RunningDevice, tailnet_ipv4, unsupported};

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
        let resolvers = split_resolvers(config, question.name()).unwrap_or(&config.resolvers);
        let addresses: Vec<_> = resolvers.iter().map(DnsResolver::udp_addr).collect();
        if addresses.is_empty()
            || addresses.iter().any(|address| {
                !matches!(address.ip(), IpAddr::V4(ip) if tailnet_ipv4(ip)) || address.port() == 0
            })
        {
            return Err(unsupported(
                "Tailscale DNS requires configured IPv4 tailnet resolvers",
            ));
        }

        // LocalBackend.QueryDNS creates a fresh recursive query and treats it as TCP input.
        let mut query = Message::new(1, MessageType::Query, OpCode::Query);
        query.metadata.recursion_desired = true;
        query.add_query(question.clone());
        let wire = query.to_vec().map_err(io::Error::other)?;
        let mut attempts = addresses
            .into_iter()
            .map(|address| self.query_split_peer(address, &query, &wire))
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
        Ok(response)
    }

    async fn query_split_peer(
        self: &Arc<Self>,
        address: SocketAddr,
        query: &Message,
        wire: &[u8],
    ) -> io::Result<Message> {
        if self
            .device()
            .peer_by_tailnet_ip(address.ip())
            .await
            .map_err(io::Error::other)?
            .is_none()
        {
            return Err(unsupported(
                "Tailscale split DNS resolver is not a tailnet peer",
            ));
        }

        let udp = self.query_split_udp(address, query, wire);
        let tcp = async {
            let mut stream = self
                .device()
                .tcp_connect(address)
                .await
                .map_err(io::Error::other)?;
            let response = FramedDnsQuery::new(wire)
                .map_err(io::Error::other)?
                .exchange(&mut stream)
                .await
                .map_err(io::Error::other)?;
            validate_response(query, response)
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

    async fn query_split_udp(
        self: &Arc<Self>,
        address: SocketAddr,
        query: &Message,
        wire: &[u8],
    ) -> io::Result<Message> {
        let transport = self.open_udp().await?;
        let socket = &transport.socket;
        socket
            .send_to(address, wire)
            .await
            .map_err(io::Error::other)?;
        let mut buffer = [0; MAX_UDP_DNS_RESPONSE + 1];
        loop {
            let (source, count) = socket
                .recv_from(&mut buffer)
                .await
                .map_err(io::Error::other)?;
            if source == address {
                if count > MAX_UDP_DNS_RESPONSE {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "oversize Tailscale DNS datagram",
                    ));
                }
                let response = Message::from_vec(&buffer[..count]).map_err(io::Error::other)?;
                return validate_response(query, response);
            }
        }
    }
}

pub(super) fn split_resolvers<'a>(config: &'a DnsConfig, name: &Name) -> Option<&'a [DnsResolver]> {
    let mut suffix = name.to_lowercase();
    while !suffix.is_root() {
        let domain = suffix.to_ascii();
        if let Some(resolvers) = config.routes.get(domain.trim_end_matches('.')) {
            return Some(resolvers);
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
