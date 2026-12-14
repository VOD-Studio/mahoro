//! Mieru CONNECT and UDP associations on authenticated TCP or UDP carriers.

mod pool;

use std::io;
use std::net::SocketAddr;
use std::ops::RangeInclusive;

use mahoro_common::metadata::Metadata;
use mahoro_common::structure::{DynValue, StructureDecoder};
use mahoro_dns::resolver::{DnsResolver, IpFamily};
use mahoro_net::datagram_queue::wildcard_addr;
use mahoro_net::interfaces::{canonical_socket_address, scoped_ipv6_socket};
use mieru_framing_rs::tcp_session::{ConnectTarget, udp};
use mieru_framing_rs::traffic::TrafficPattern;
use tokio::io::{ReadHalf, WriteHalf};
use tokio::sync::Mutex;

use crate::adapter::{
    BoxFuture, BoxedStream, DatagramSocket, DelayHistory, DelayStore, DialContext,
    DirectIpPreference, DnsService, ProxyAdapter, ProxyType, TrackedDatagram,
    with_pending_handshake, with_remote_ip,
};
use pool::{Connection, Lease, LeasedStream, Pool};

pub(super) struct Config {
    server: String,
    ports: RangeInclusive<u16>,
    username: String,
    password: Vec<u8>,
    factor: usize,
    traffic_pattern: TrafficPattern,
    packet_transport: bool,
    no_wait: bool,
    udp: bool,
    interface: Option<String>,
    routing_mark: Option<u32>,
    preference: DirectIpPreference,
}

impl Config {
    pub(super) fn parse(name: &str, fields: &StructureDecoder<'_>) -> Result<Self, String> {
        Self::parse_with_quote(name, fields, |value| format!("{value:?}"))
    }

    pub(super) fn parse_with_quote(
        name: &str,
        fields: &StructureDecoder<'_>,
        quote: fn(&str) -> String,
    ) -> Result<Self, String> {
        let missing: Vec<_> = ["name", "password", "server", "transport", "username"]
            .into_iter()
            .filter(|field| fields.get(field).is_none())
            .collect();
        if !missing.is_empty() {
            return Err(format!("'' has unset fields: {}", missing.join(", ")));
        }
        let text = |key| {
            fields
                .get_string_opt(key)
                .map(Option::unwrap_or_default)
                .map_err(|error| error.to_string())
        };
        let flag = |key| {
            fields
                .get_bool_opt(key)
                .map(Option::unwrap_or_default)
                .map_err(|error| error.to_string())
        };
        let number = |key| {
            fields
                .get_i64_opt(key)
                .map(Option::unwrap_or_default)
                .map_err(|error| error.to_string())
        };
        let transport = text("transport")?;
        let server = text("server")?;
        let username = text("username")?;
        let password = match fields.get("password") {
            Some(DynValue::ByteString(bytes)) => bytes.clone(),
            _ => text("password")?.into_bytes(),
        };
        let port_range = text("port-range")?;
        let port = number("port")?;
        let handshake_mode = text("handshake-mode")?;
        let multiplexing = text("multiplexing")?;
        let traffic_pattern = text("traffic-pattern")?;
        let invalid = |error: &str| {
            format!("failed to build mieru client config: failed to validate mieru option: {error}")
        };
        if name.is_empty() {
            return Err(invalid("name is empty"));
        }
        if server.is_empty() {
            return Err(invalid("server is empty"));
        }
        let ports = parse_ports(port, &port_range).map_err(invalid)?;
        if !matches!(transport.as_str(), "TCP" | "UDP") {
            return Err(invalid("transport must be TCP or UDP"));
        }
        if username.is_empty() {
            return Err(invalid("username is empty"));
        }
        if password.is_empty() {
            return Err(invalid("password is empty"));
        }
        let factor = match multiplexing.as_str() {
            "MULTIPLEXING_OFF" => 0,
            "" | "MULTIPLEXING_DEFAULT" | "MULTIPLEXING_LOW" => 1,
            "MULTIPLEXING_MIDDLE" => 2,
            "MULTIPLEXING_HIGH" => 3,
            _ => {
                return Err(invalid(&format!(
                    "invalid multiplexing level: {multiplexing}"
                )));
            }
        };
        if !matches!(
            handshake_mode.as_str(),
            "" | "HANDSHAKE_DEFAULT" | "HANDSHAKE_STANDARD" | "HANDSHAKE_NO_WAIT"
        ) {
            return Err(invalid(&format!(
                "invalid handshake mode: {handshake_mode}"
            )));
        }
        let traffic_pattern =
            TrafficPattern::parse(&traffic_pattern).map_err(|error| invalid(&error))?;
        if let Some(field) = [("name", username.len()), ("password", password.len())]
            .into_iter()
            .find_map(|(field, length)| (length > 64).then_some(field))
        {
            return Err(format!(
                "failed to store mieru client config: invalid client config: user {field} exceeds 64 bytes"
            ));
        }
        // The client stores the original range after scanning the option.
        // Its port binding parser then accepts only two unsigned decimals.
        if !port_range.is_empty()
            && !port_range.split_once('-').is_some_and(|(start, end)| {
                start.bytes().all(|c| c.is_ascii_digit()) && end.bytes().all(|c| c.is_ascii_digit())
            })
        {
            return Err(format!(
                "failed to store mieru client config: invalid client config: unable to parse port range {}",
                quote(&port_range)
            ));
        }
        let interface = text("interface-name")?;
        let routing_mark = number("routing-mark")? as u32;
        Ok(Self {
            server,
            ports,
            username,
            password,
            factor,
            traffic_pattern,
            packet_transport: transport == "UDP",
            no_wait: handshake_mode == "HANDSHAKE_NO_WAIT",
            udp: flag("udp")?,
            interface: (!interface.is_empty()).then_some(interface),
            routing_mark: (routing_mark != 0).then_some(routing_mark),
            preference: DirectIpPreference::from_config(&text("ip-version")?),
        })
    }
}

// fmt.Sscanf("%d-%d") reads two signed integers, skipping leading
// non-newline whitespace at each number and leaving any trailing text.
fn scan_port(text: &str) -> Option<(isize, &str)> {
    let text = text.trim_start_matches(|c: char| c != '\n' && c.is_whitespace());
    let digits = text.strip_prefix(['+', '-']).unwrap_or(text);
    let tail = digits.trim_start_matches(|c: char| c.is_ascii_digit());
    Some((text[..text.len() - tail.len()].parse().ok()?, tail))
}

fn parse_ports(port: i64, range: &str) -> Result<RangeInclusive<u16>, &'static str> {
    if range.is_empty() {
        if port == 0 {
            return Err("either port or port-range must be set");
        }
        let port = u16::try_from(port).map_err(|_| "port must be between 1 and 65535")?;
        return Ok(port..=port);
    }
    if port != 0 {
        return Err("port and port-range cannot be set at the same time");
    }
    let (start, rest) = scan_port(range).ok_or("invalid port-range format")?;
    let (end, _) = rest
        .strip_prefix('-')
        .and_then(scan_port)
        .ok_or("invalid port-range format")?;
    let start = u16::try_from(start)
        .ok()
        .filter(|port| *port != 0)
        .ok_or("begin port must be between 1 and 65535")?;
    let end = u16::try_from(end)
        .ok()
        .filter(|port| *port != 0)
        .ok_or("end port must be between 1 and 65535")?;
    if start > end {
        return Err("begin port must be less than or equal to end port");
    }
    Ok(start..=end)
}

pub(super) struct Mieru {
    name: String,
    server: String,
    ports: RangeInclusive<u16>,
    packet_transport: bool,
    no_wait: bool,
    udp: bool,
    interface: Option<String>,
    routing_mark: Option<u32>,
    preference: DirectIpPreference,
    pool: Pool,
    delays: DelayStore,
}

impl Mieru {
    pub(super) fn from_config(name: String, fields: &StructureDecoder<'_>) -> Result<Self, String> {
        let config = Config::parse(&name, fields)?;
        let pool = Pool::new(
            &config.username,
            &config.password,
            config.factor,
            config.traffic_pattern,
        )
        .map_err(|error| error.to_string())?;
        Ok(Self {
            name,
            server: config.server,
            ports: config.ports,
            packet_transport: config.packet_transport,
            no_wait: config.no_wait,
            udp: config.udp,
            interface: config.interface,
            routing_mark: config.routing_mark,
            preference: config.preference,
            pool,
            delays: DelayStore::default(),
        })
    }

    async fn dial_carrier(&self, ctx: &DialContext) -> io::Result<Connection> {
        let port = rand::random_range(self.ports.clone());
        if !self.packet_transport
            && let Some(stream) = ctx.dial_via_proxy(&self.server, port).await?
        {
            return Ok(Connection::Stream(stream));
        }
        let resolver = ctx.resolver.proxy_server();
        let resolved = match self.preference.only() {
            Some(family) => resolver.resolve_real_ip_family(&self.server, family).await,
            None => resolver.resolve_real_ip(&self.server).await,
        }
        .map_err(io::Error::other)?;
        let mut options = ctx.dialer.default_options().clone();
        options.interface_name = self.interface.clone().or(options.interface_name);
        options.routing_mark = self.routing_mark.or(options.routing_mark);
        if self.packet_transport {
            let peer = resolved
                .choose_socket_addr(self.preference.preferred().unwrap_or(IpFamily::V4), port)
                .map(canonical_socket_address)
                .ok_or_else(|| io::Error::other("Mieru server did not resolve"))?;
            let socket = if let Some(socket) = ctx.dial_datagram_via_proxy(peer).await? {
                socket
            } else {
                let socket = ctx
                    .dialer
                    .bind_udp_for(wildcard_addr(peer), peer, Some(&options))?;
                Box::new(super::DirectDatagram {
                    _registration: None,
                    socket,
                    dual_stack: false,
                })
            };
            return Ok(Connection::Packet { socket, peer });
        }
        let targets: Vec<_> = resolved
            .socket_addrs(port)
            .map(canonical_socket_address)
            .collect();
        let tcp = if let Some(family) = self.preference.preferred() {
            ctx.dialer
                .dial_tcp_preferred(&targets, family == IpFamily::V6, Some(&options))
                .await?
        } else {
            ctx.dialer
                .dial_tcp_concurrent(&targets, Some(&options))
                .await?
        };
        Ok(Connection::Stream(Box::new(tcp)))
    }
}

impl ProxyAdapter for Mieru {
    fn name(&self) -> &str {
        &self.name
    }

    fn proxy_type(&self) -> ProxyType {
        ProxyType::Mieru
    }

    fn support_udp(&self) -> bool {
        self.udp
    }

    fn support_uot(&self) -> bool {
        true
    }

    fn dial_tcp<'a>(
        &'a self,
        metadata: &'a Metadata,
        ctx: &'a DialContext,
    ) -> BoxFuture<'a, io::Result<BoxedStream>> {
        Box::pin(async move {
            let port = metadata.dst_port;
            let target = if !metadata.host.is_empty() {
                ConnectTarget::Domain {
                    name: metadata.host.clone(),
                    port,
                }
            } else if let Some(ip) = metadata.dst_ip {
                ConnectTarget::Socket(SocketAddr::new(ip, port))
            } else {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "destination has neither IP nor host",
                ));
            };
            let mut lease = self.pool.reserve(|| self.dial_carrier(ctx)).await?;
            let peer = lease.remote_ip();
            if self.no_wait {
                let stream = lease.client().connect_early(&target)?;
                lease.opened();
                return Ok(with_pending_handshake(
                    Box::new(LeasedStream::new(stream, lease)),
                    peer,
                ));
            }
            let stream = lease.client().connect(&target).await?.into_stream();
            lease.opened();
            Ok(with_remote_ip(
                Box::new(LeasedStream::new(stream, lease)),
                peer,
            ))
        })
    }

    fn dial_datagram<'a>(
        &'a self,
        metadata: &'a Metadata,
        ctx: &'a DialContext,
    ) -> BoxFuture<'a, io::Result<TrackedDatagram>> {
        Box::pin(async move {
            let destination = resolve_udp(&ctx.resolver, self.preference, metadata).await?;
            let mut lease = self.pool.reserve(|| self.dial_carrier(ctx)).await?;
            let stream: BoxedStream = if self.no_wait {
                Box::new(lease.client().associate_udp_early(destination)?)
            } else {
                Box::new(
                    lease
                        .client()
                        .associate_udp_to(destination)
                        .await?
                        .into_stream(),
                )
            };
            lease.opened();
            let (reader, writer) = udp::split(stream);
            let socket = Datagrams {
                reader: Mutex::new(reader),
                writer: Mutex::new(writer),
                resolver: ctx.dns_service(),
                preference: self.preference,
                _lease: lease,
            };
            Ok(TrackedDatagram {
                socket: Box::new(socket),
                destination,
                direct_ip_preference: None,
                chain: vec![self.name.clone()],
                provider_chain: vec![self.provider_name().to_owned()],
                remote_destination: self.server.clone(),
            })
        })
    }

    fn record_delay(&self, delay_ms: u16) {
        self.delays.push(delay_ms);
    }

    fn delay_history(&self) -> Vec<DelayHistory> {
        self.delays.history()
    }

    fn delay_store(&self) -> Option<&DelayStore> {
        Some(&self.delays)
    }
}

struct Datagrams {
    reader: Mutex<udp::DatagramReader<ReadHalf<BoxedStream>>>,
    writer: Mutex<udp::DatagramWriter<WriteHalf<BoxedStream>>>,
    resolver: DnsService,
    preference: DirectIpPreference,
    _lease: Lease,
}

impl DatagramSocket for Datagrams {
    fn resolve_target<'a>(
        &'a self,
        metadata: &'a Metadata,
    ) -> Option<BoxFuture<'a, io::Result<SocketAddr>>> {
        Some(Box::pin(async move {
            let resolver =
                (self.resolver)().ok_or_else(|| io::Error::other("DNS service is unavailable"))?;
            resolve_udp(&resolver, self.preference, metadata).await
        }))
    }

    fn send_to<'a>(
        &'a self,
        payload: &'a [u8],
        target: SocketAddr,
    ) -> BoxFuture<'a, io::Result<usize>> {
        Box::pin(async move {
            self.writer
                .lock()
                .await
                .send(&ConnectTarget::Socket(target), payload)
                .await?;
            Ok(payload.len())
        })
    }

    fn recv_from<'a>(
        &'a self,
        output: &'a mut [u8],
    ) -> BoxFuture<'a, io::Result<(usize, SocketAddr)>> {
        Box::pin(async move {
            let (source, payload) = self
                .reader
                .lock()
                .await
                .receive()
                .await?
                .ok_or(io::ErrorKind::UnexpectedEof)?;
            let ConnectTarget::Socket(source) = source else {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "peer used FQDN in UDP associate header",
                ));
            };
            if payload.is_empty() {
                // The pinned SOCKS UDP wrapper reports EOF once the address exhausts its reader.
                return Err(io::ErrorKind::UnexpectedEof.into());
            }
            let len = output.len().min(payload.len());
            output[..len].copy_from_slice(&payload[..len]);
            Ok((len, canonical_socket_address(source)))
        })
    }
}

async fn resolve_udp(
    resolver: &DnsResolver,
    preference: DirectIpPreference,
    metadata: &Metadata,
) -> io::Result<SocketAddr> {
    let port = metadata.dst_port;
    if let Some(scope) = metadata.scoped_destination() {
        return Ok(scoped_ipv6_socket(scope.address, &scope.zone, port));
    }
    if let Some(ip) = metadata.dst_ip {
        return Ok(SocketAddr::new(ip.to_canonical(), port));
    }
    let resolved = match preference.only() {
        Some(family) => {
            resolver
                .resolve_real_ip_family(&metadata.host, family)
                .await
        }
        None => resolver.resolve_real_ip(&metadata.host).await,
    }
    .map_err(io::Error::other)?;
    resolved
        .choose_socket_addr(preference.preferred().unwrap_or(IpFamily::V4), port)
        .ok_or_else(|| io::Error::other("UDP destination did not resolve"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn option_scanning_distinguishes_integer_overflow_from_port_bounds() {
        for invalid in ["", "-", "123 -1", "1-\n2", "999999999999999999999-1"] {
            assert!(parse_ports(0, invalid).is_err());
        }
        assert_eq!(
            parse_ports(0, " -1-0"),
            Err("begin port must be between 1 and 65535")
        );
        assert_eq!(
            parse_ports(0, "1--2"),
            Err("end port must be between 1 and 65535")
        );
        assert_eq!(parse_ports(0, "+1- 02trailing"), Ok(1..=2));
    }
}
