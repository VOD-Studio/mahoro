//! DNS over UDP and TCP for the daemon's configured listener.

use std::io;
use std::net::IpAddr;
use std::ops::ControlFlow::{self, Break, Continue};
use std::sync::Arc;
use std::time::Duration;

use hickory_proto::op::{Edns, Header, Message, MessageType, OpCode, Query, ResponseCode};
use hickory_proto::rr::{Name, RecordType};
use hickory_proto::serialize::binary::{
    BinDecodable, BinDecoder, BinEncodable, BinEncoder, DecodeError,
};
use mahoro_common::buffer_pool::PooledBuffer;
use mahoro_net::listener::TcpAcceptor;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::task::JoinSet;
use tokio::time::timeout;

use crate::resolver::{DEFAULT_DNS_TIMEOUT, DnsResolver, HOSTS_TTL, ServiceQuery, UdpFastAnswer};

const MAX_UDP_QUERIES: usize = 256;
const UDP_READ_BURST: usize = 16;
const MAX_TCP_CLIENTS: usize = 256;
const TCP_IDLE: Duration = Duration::from_secs(8);
const DEFAULT_EDNS_SIZE: u16 = 1232;
/// Maximum datagram size for relayed DNS messages.
pub const SAFE_RELAY_SIZE: u16 = 2048;

pub async fn serve_udp(
    socket: UdpSocket,
    resolver: impl Fn() -> Arc<DnsResolver>,
) -> io::Result<()> {
    serve_udp_until(socket, resolver, std::future::pending()).await
}

/// 停止接收后等待全部在途请求释放套接字，返回时调用方可以立即重新绑定。
pub async fn serve_udp_until(
    socket: UdpSocket,
    resolver: impl Fn() -> Arc<DnsResolver>,
    stop: impl Future<Output = ()>,
) -> io::Result<()> {
    let socket = Arc::new(socket);
    let mut buffer = Vec::with_capacity(u16::MAX as usize);
    let mut queries = JoinSet::new();
    let result = tokio::select! {
        biased;
        _ = stop => Ok(()),
        result = async {
            loop {
                while queries.try_join_next().is_some() {}
                tokio::select! {
                    biased;
                    result = socket.readable() => result?,
                    _ = queries.join_next(), if !queries.is_empty() => continue,
                }
                // Drain a bounded burst per readiness notification. Resolve the
                // active configuration for each datagram, including across reload.
                for _ in 0..UDP_READ_BURST {
                    buffer.clear();
                    let (_, peer) = match socket.try_recv_buf_from(&mut buffer) {
                        Ok(received) => received,
                        Err(error) if error.kind() == io::ErrorKind::WouldBlock => break,
                        // Windows can report ICMP port-unreachable from a previous send.
                        Err(error) if error.kind() == io::ErrorKind::ConnectionReset => continue,
                        Err(error) => return Err(error),
                    };
                    let resolver = resolver();
                    match prepare_udp(&resolver, &mut buffer) {
                        Some(Break(())) => {
                            if let Err(err) = socket.try_send_to(&buffer, peer)
                                && err.kind() == io::ErrorKind::WouldBlock
                            {
                                let _ = socket.send_to(&buffer, peer).await;
                            }
                        }
                        Some(Continue((query, pending))) => {
                            if queries.len() == MAX_UDP_QUERIES && queries.try_join_next().is_none() {
                                continue;
                            }
                            let sock = Arc::clone(&socket);
                            queries.spawn(async move {
                                let mut response = answer_query(&resolver, &query, pending).await;
                                add_edns(&query, &mut response);
                                if let Ok(wire) = encode(&response, Some(query.max_payload())) {
                                    let _ = sock.send_to(&wire, peer).await;
                                }
                            });
                        }
                        None => {}
                    }
                }
            }
        } => result,
    };
    queries.shutdown().await;
    result
}

pub async fn serve_tcp(
    listener: TcpListener,
    resolver: impl Fn() -> Arc<DnsResolver> + Clone + Send + 'static,
) -> io::Result<()> {
    serve_tcp_until(listener, resolver, std::future::pending()).await
}

/// 停止接收后等待全部在途请求释放套接字，返回时调用方可以立即重新绑定。
pub async fn serve_tcp_until(
    listener: TcpListener,
    resolver: impl Fn() -> Arc<DnsResolver> + Clone + Send + 'static,
    stop: impl Future<Output = ()>,
) -> io::Result<()> {
    let mut listener = TcpAcceptor::new(listener);
    let mut clients = JoinSet::new();
    let result = tokio::select! {
        biased;
        _ = stop => Ok(()),
        result = async {
            loop {
                tokio::select! {
                    result = listener.accept(), if clients.len() < MAX_TCP_CLIENTS => {
                        let (stream, _) = result?;
                        clients.spawn(tcp_client(stream, resolver.clone()));
                    }
                    _ = clients.join_next(), if !clients.is_empty() => {}
                }
            }
        } => result,
    };
    clients.shutdown().await;
    result
}

async fn tcp_client(
    mut stream: TcpStream,
    resolver: impl Fn() -> Arc<DnsResolver>,
) -> io::Result<()> {
    loop {
        let wire = timeout(TCP_IDLE, async {
            let size = stream.read_u16().await?;
            let mut wire = PooledBuffer::new_unzeroed(usize::from(size));
            stream.read_exact(&mut wire).await?;
            Ok::<_, io::Error>(wire)
        })
        .await??;
        let resolver = resolver();
        let Some((query, step)) = prepare_answer(&resolver, &wire) else {
            return Ok(());
        };
        drop(wire);
        let mut response = match step {
            Break(response) => response,
            Continue(pending) => answer_query(&resolver, &query, pending).await,
        };
        add_edns(&query, &mut response);
        let Ok(response) = encode(&response, None) else {
            return Ok(());
        };
        let size = u16::try_from(response.len()).map_err(io::Error::other)?;
        timeout(DEFAULT_DNS_TIMEOUT, async {
            stream.write_u16(size).await?;
            stream.write_all(&response).await
        })
        .await??;
    }
}

fn prepare_udp(
    resolver: &DnsResolver,
    wire: &mut Vec<u8>,
) -> Option<ControlFlow<(), (Message, ServiceQuery)>> {
    if let Some(result) = answer_udp_addresses(resolver, wire) {
        return Some(result);
    }
    let (query, step) = prepare_answer(resolver, wire)?;
    let mut response = match step {
        Break(response) => response,
        Continue(pending) => return Some(Continue((query, pending))),
    };
    add_edns(&query, &mut response);
    wire.clear();
    encode_into(&response, Some(query.max_payload()), wire).ok()?;
    Some(Break(()))
}

/// Reuse the original question for a single uncompressed IN A/AAAA query.
fn answer_udp_addresses(
    resolver: &DnsResolver,
    wire: &mut Vec<u8>,
) -> Option<ControlFlow<(), (Message, ServiceQuery)>> {
    let [
        _,
        _,
        0..=1,
        flags,
        0,
        1,
        0,
        0,
        0,
        0,
        0,
        0,
        labels @ ..,
        0,
        0,
        kind @ (1 | 28),
        0,
        1,
    ] = wire.as_slice()
    else {
        return None;
    };
    if flags & !0x30 != 0 || labels.is_empty() || labels.len() > 254 {
        return None;
    }
    // Only accept labels whose Hickory display form needs no escaping or IDNA.
    let mut name = [0; 254];
    let mut pos = 0;
    while pos < labels.len() {
        let len = usize::from(labels[pos]);
        let end = pos + 1 + len;
        let label = labels.get(pos + 1..end)?;
        if !(1..=63).contains(&len)
            || label[0] == b'-'
            || label.starts_with(b"xn--")
            || !label
                .iter()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'-' | b'_'))
        {
            return None;
        }
        name[pos] = b'.';
        name[pos + 1..end].copy_from_slice(label);
        pos = end;
    }
    let domain = std::str::from_utf8(&name[1..pos]).ok()?;
    let kind = *kind;
    let (qtype, size) = if kind == 1 {
        (RecordType::A, 4u8)
    } else {
        (RecordType::AAAA, 16)
    };
    let mut header = [0xc0, 12, 0, kind, 0, 1, 0, 0, 0, 0, 0, size];
    // Hickory temporarily emits the full owner name before compressing it.
    // Fall back if even that transient write might hit the 512-byte limit.
    let capacity =
        512usize.saturating_sub(wire.len() + labels.len()) / (header.len() + usize::from(size));
    let mut emit = |wire: &mut Vec<u8>, ip, ttl: u32| {
        wire[7] += 1; // ANCOUNT is bounded by the datagram size.
        header[6..10].copy_from_slice(&ttl.to_be_bytes());
        wire.extend_from_slice(&header);
        match ip {
            IpAddr::V4(v4) => wire.extend_from_slice(&v4.octets()),
            IpAddr::V6(v6) => wire.extend_from_slice(&v6.octets()),
        }
    };
    if resolver
        .emit_udp_hosts(domain, qtype, capacity, |ip| emit(wire, ip, HOSTS_TTL))?
        .is_break()
    {
        wire[3] = 0x80; // RA
    } else {
        // The packet shape above excludes OPT, signatures and extra questions.
        // Serve FakeIP and fresh cached answers inline; materialize a Message
        // and Query only on a miss.
        match resolver.udp_after_hosts(domain, qtype, capacity) {
            Break(UdpFastAnswer::FakeIp { ip, ttl }) => {
                wire[3] = 0x80; // RA
                if let Some(ip) = ip {
                    emit(wire, ip, ttl);
                }
            }
            Break(UdpFastAnswer::Cached { answer, elapsed }) => {
                let response = answer.metadata;
                wire[3] = (u8::from(response.recursion_available) << 7)
                    | (u8::from(response.authentic_data) << 5)
                    | (u8::from(response.checking_disabled) << 4);
                for &(ip, ttl) in &answer.records {
                    emit(wire, ip, ttl.saturating_sub(elapsed).max(1));
                }
            }
            Continue(pending) => {
                let question = Query::from_bytes(&wire[12..]).ok()?;
                let mut query = Message::new(0, MessageType::Query, OpCode::Query);
                query.metadata = Header::from_bytes(wire).ok()?.metadata;
                query.add_query(question);
                return Some(Continue((query, pending)));
            }
        }
    }
    wire[2] |= 0x84; // QR, AA; preserve RD.
    Some(Break(()))
}

fn prepare_answer(
    resolver: &DnsResolver,
    wire: &[u8],
) -> Option<(Message, ControlFlow<Message, ServiceQuery>)> {
    let query = Message::from_bytes(wire).ok()?;
    if query.metadata.message_type == MessageType::Response {
        return None;
    }
    let step = if query.metadata.op_code != OpCode::Query {
        Break(error_response(&query, ResponseCode::NotImp))
    } else if query.queries.len() != 1 {
        Break(error_response(&query, ResponseCode::FormErr))
    } else {
        resolver.start_service(&query).map_break(|result| {
            result.unwrap_or_else(|_| error_response(&query, ResponseCode::ServFail))
        })
    };
    Some((query, step))
}

async fn answer_query(resolver: &DnsResolver, query: &Message, pending: ServiceQuery) -> Message {
    resolver
        .finish_service(query, pending, None)
        .await
        .unwrap_or_else(|_| error_response(query, ResponseCode::ServFail))
}

/// Resolves a DNS packet received by a relay such as the controller's DoH endpoint.
pub async fn relay_dns_packet(resolver: &DnsResolver, wire: &[u8]) -> Result<Vec<u8>, String> {
    relay_dns_message(resolver, wire, true).await
}

/// Resolves a relayed DNS message. A datagram answer is cut to the size the query allows;
/// one for a stream, such as hijacked TCP DNS, is whole.
pub async fn relay_dns_message(
    resolver: &DnsResolver,
    wire: &[u8],
    datagram: bool,
) -> Result<Vec<u8>, String> {
    let query = decode_relay(wire)?;
    let result = if resolver.has_dns_service() {
        resolver.exchange_service(&query, true).await.ok()
    } else {
        None
    };
    let (mut response, limit) = match result {
        Some(mut response) => {
            add_edns(&query, &mut response);
            let limit = datagram.then(|| query.max_payload().min(SAFE_RELAY_SIZE));
            (response, limit)
        }
        None => (error_response(&query, ResponseCode::ServFail), None),
    };
    response.metadata.id = query.id;
    response.metadata.message_type = MessageType::Response;
    response.metadata.op_code = query.op_code;
    if query.op_code == OpCode::Query {
        response.metadata.recursion_desired = query.recursion_desired;
        response.metadata.checking_disabled = query.checking_disabled;
    }
    response.queries.clear();
    response.queries.extend(query.queries.into_iter().next());
    encode(&response, limit).map_err(|error| error.to_string())
}

fn decode_relay(wire: &[u8]) -> Result<Message, &'static str> {
    let mut decoder = BinDecoder::new(wire);
    let Header { metadata, counts } = Header::read(&mut decoder).map_err(|_| {
        if wire.len() < 12 {
            "dns: overflow unpacking uint16"
        } else {
            "dns: bad rdata"
        }
    })?;
    let mut query = Message::query();
    query.metadata = metadata;
    // A header on its own is accepted regardless of the section counts.
    if decoder.is_empty() {
        return Ok(query);
    }
    for _ in 0..counts.queries {
        let name = Name::read(&mut decoder).map_err(relay_decode_error)?;
        // The reference accepts a question that ends at the name or omits the class.
        let kind = match decoder.len() {
            0 => 0,
            _ => decoder
                .read_u16()
                .map_err(|_| "dns: overflow unpacking uint16")?
                .unverified(),
        };
        let class = if decoder.len() < 2 {
            decoder
                .read_slice(decoder.len())
                .map_err(relay_decode_error)?;
            0
        } else {
            decoder.read_u16().map_err(relay_decode_error)?.unverified()
        };
        let mut question = Query::query(name, kind.into());
        question.set_query_class(class.into());
        query.add_query(question);
    }
    (query.answers, _, _) =
        Message::read_records(&mut decoder, counts.answers.into(), false, query.op_code)
            .map_err(relay_decode_error)?;
    (query.authorities, _, _) = Message::read_records(
        &mut decoder,
        counts.authorities.into(),
        false,
        query.op_code,
    )
    .map_err(relay_decode_error)?;
    (query.additionals, query.edns, query.signature) =
        Message::read_records(&mut decoder, counts.additionals.into(), true, query.op_code)
            .map_err(relay_decode_error)?;
    if let Some(edns) = &query.edns {
        query.metadata.merge_response_code(edns.rcode_high());
    }
    Ok(query)
}

fn relay_decode_error(error: DecodeError) -> &'static str {
    match error {
        DecodeError::InsufficientBytes => "dns: buffer size too small",
        DecodeError::DomainNameTooLong(_) => "dns: domain name exceeded 255 wire-format octets",
        DecodeError::PointerNotPriorToLabel { .. } => "dns: too many compression pointers",
        _ => "dns: bad rdata",
    }
}

fn add_edns(query: &Message, response: &mut Message) {
    if let Some(request_edns) = &query.edns
        && response.edns.is_none()
    {
        let mut edns = Edns::new();
        edns.set_max_payload(DEFAULT_EDNS_SIZE)
            .set_dnssec_ok(request_edns.flags().dnssec_ok);
        response.set_edns(edns);
    }
}

fn encode(response: &Message, max_size: Option<u16>) -> Result<Vec<u8>, hickory_proto::ProtoError> {
    let mut wire = Vec::with_capacity(512);
    encode_into(response, max_size, &mut wire)?;
    Ok(wire)
}

fn encode_into(
    response: &Message,
    max_size: Option<u16>,
    wire: &mut Vec<u8>,
) -> Result<(), hickory_proto::ProtoError> {
    let mut encoder = BinEncoder::new(wire);
    if let Some(max_size) = max_size {
        encoder.set_max_size(max_size);
    }
    response.emit(&mut encoder)
}

fn error_response(query: &Message, code: ResponseCode) -> Message {
    let mut response = Message::error_msg(query.metadata.id, query.metadata.op_code, code);
    response.metadata.recursion_desired = query.metadata.recursion_desired;
    response.queries.extend(query.queries.first().cloned());
    response
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hosts::{HostValue, HostsTable};
    use crate::resolver::ResolverConfig;
    use mahoro_common::constant::DnsMode;

    fn resolver() -> DnsResolver {
        let mut hosts = HostsTable::new(false);
        hosts
            .insert(
                "+.example",
                ["192.0.2.2", "::ffff:192.0.2.4", "192.0.2.1", "192.0.2.2"]
                    .map(HostValue::parse)
                    .into(),
            )
            .unwrap();
        hosts.insert_str("alias.example", "target.example").unwrap();
        DnsResolver::new(ResolverConfig {
            mode: DnsMode::FakeIp,
            fakeip_disable_mapping: true,
            hosts: Arc::new(hosts),
            ..Default::default()
        })
    }

    fn query(name: &str, kind: RecordType) -> Vec<u8> {
        let mut message = Message::query();
        message.metadata.id = 0x1234;
        message.metadata.recursion_desired = kind == RecordType::A;
        message.metadata.checking_disabled = true;
        message.metadata.authentic_data = true;
        message.add_query(Query::query(Name::from_ascii(name).unwrap(), kind));
        message.to_bytes().unwrap()
    }

    fn regular_answer(resolver: &DnsResolver, wire: &[u8]) -> Vec<u8> {
        let (query, Break(mut response)) = prepare_answer(resolver, wire).unwrap() else {
            panic!("expected a synchronous Hosts response")
        };
        add_edns(&query, &mut response);
        encode(&response, Some(query.max_payload())).unwrap()
    }

    #[tokio::test]
    async fn udp_cache_reuses_the_question_and_ages_each_address_without_replaying_opt() {
        use crate::resolver::NameServer;
        use hickory_proto::rr::{RData, Record};

        let upstream = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let server = NameServer::parse(&upstream.local_addr().unwrap().to_string()).unwrap();
        let resolver = DnsResolver::new(ResolverConfig {
            mode: DnsMode::Mapping,
            nameservers: vec![server],
            use_hosts: false,
            ipv6: true,
            ..Default::default()
        });
        let name = "MiXeD.test";
        for (kind, ips) in [
            (RecordType::A, ["192.0.2.1", "192.0.2.2"]),
            (RecordType::AAAA, ["2001:db8::1", "2001:db8::2"]),
        ] {
            let mut request = Message::from_bytes(&query(name, kind)).unwrap();
            let question = request.queries[0].clone();
            let mut response = Message::response(request.id, OpCode::Query);
            response.metadata.authentic_data = true;
            response.metadata.recursion_available = true;
            response.add_query(question.clone());
            if kind == RecordType::A {
                response.set_edns(Edns::new());
            }
            for (ip, ttl) in ips.into_iter().zip([120, 155]) {
                let data = match ip.parse().unwrap() {
                    IpAddr::V4(ip) => RData::A(ip.into()),
                    IpAddr::V6(ip) => RData::AAAA(ip.into()),
                };
                response.add_answer(Record::from_rdata(question.name().clone(), ttl, data));
            }
            let reply = async {
                let mut buf = [0; 512];
                let (_, peer) = upstream.recv_from(&mut buf).await.unwrap();
                upstream
                    .send_to(&response.to_bytes().unwrap(), peer)
                    .await
                    .unwrap();
            };
            let (result, ()) = timeout(DEFAULT_DNS_TIMEOUT, async {
                tokio::join!(resolver.exchange_upstream(&request), reply)
            })
            .await
            .unwrap();
            result.unwrap();
            request.metadata.id = 0xabcd;
            request.metadata.recursion_desired = kind == RecordType::AAAA;
            let mut wire = request.to_bytes().unwrap();
            assert!(matches!(prepare_udp(&resolver, &mut wire), Some(Break(()))));
            let hit = Message::from_bytes(&wire).unwrap();
            let ttl = hit.answers[0].ttl;
            assert!((1..=120).contains(&ttl));
            response.metadata.id = request.id;
            response.metadata.recursion_desired = request.recursion_desired;
            response.metadata.authoritative = true;
            response.edns = None;
            response.answers[0].ttl = ttl;
            response.answers[1].ttl = ttl + 35;
            assert_eq!(wire, response.to_bytes().unwrap());
            for ip in ips {
                assert_eq!(
                    resolver.mapped_host(ip.parse().unwrap()).as_deref(),
                    Some(name)
                );
            }

            #[cfg(feature = "embed")]
            {
                use std::sync::atomic::{AtomicUsize, Ordering};

                let calls = Arc::new(AtomicUsize::new(0));
                let observed = calls.clone();
                resolver.set_query_observer(Some(Arc::new(move |record| {
                    assert!(record.cached);
                    assert_eq!(record.message.unwrap().id, 0xabcd);
                    observed.fetch_add(1, Ordering::Relaxed);
                })));
                let mut wire = request.to_bytes().unwrap();
                let Some(Continue((question, pending))) = prepare_udp(&resolver, &mut wire) else {
                    panic!("observed hits require the full service")
                };
                answer_query(&resolver, &question, pending).await;
                assert_eq!(calls.load(Ordering::Relaxed), 1);
                resolver.set_query_observer(None);
            }

            // The owner retains its original spelling even when a later
            // question hits the same case-insensitive cache key.
            let mut changed = query("mixed.test", kind);
            let Some(Continue((question, pending))) = prepare_udp(&resolver, &mut changed) else {
                panic!("different owner case needs the full encoder")
            };
            let answer = answer_query(&resolver, &question, pending).await;
            assert_eq!(answer.queries[0].name().to_ascii(), "mixed.test.");
            assert_eq!(answer.answers[0].name.to_ascii(), "MiXeD.test.");
        }
    }

    #[test]
    fn udp_hosts_preserves_wire_order_case_and_live_overlays() {
        let resolver = resolver();
        let name = "HoSt_2.x-1.Example";
        for (kind, ip) in [
            (RecordType::A, "192.0.2.1"),
            (RecordType::AAAA, "192.0.2.4"),
        ] {
            let request = query(name, kind);
            let mut reply = request.clone();
            assert!(
                answer_udp_addresses(&resolver, &mut reply)
                    .unwrap()
                    .is_break()
            );
            assert_eq!(
                resolver.mapped_host(ip.parse().unwrap()).as_deref(),
                Some(name)
            );
            assert_eq!(reply, regular_answer(&resolver, &request));
        }
        resolver.set_module_hosts([(name.to_owned(), vec![HostValue::parse("2001:db8::1")])]);
        for kind in [RecordType::A, RecordType::AAAA] {
            let request = query(name, kind);
            let mut reply = request.clone();
            assert!(
                answer_udp_addresses(&resolver, &mut reply)
                    .unwrap()
                    .is_break()
            );
            assert_eq!(reply, regular_answer(&resolver, &request));
        }
    }

    #[test]
    fn udp_hosts_defers_aliases_idna_edns_and_truncation_without_partial_writes() {
        let resolver = resolver();
        let mut edns = Message::from_bytes(&query("host.example", RecordType::A)).unwrap();
        edns.set_edns(Edns::new());
        resolver.set_module_hosts([(
            "large.example".to_owned(),
            vec![HostValue::parse("192.0.2.1"); 32],
        )]);
        for mut request in [
            query("alias.example", RecordType::A),
            query("xn--bcher-kva.example", RecordType::A),
            query("large.example", RecordType::A),
            edns.to_bytes().unwrap(),
        ] {
            let original = request.clone();
            assert!(answer_udp_addresses(&resolver, &mut request).is_none());
            assert_eq!(request, original);
            assert!(matches!(
                prepare_udp(&resolver, &mut request),
                Some(Break(()))
            ));
            assert_eq!(request, regular_answer(&resolver, &original));
        }
    }

    #[test]
    fn udp_hosts_miss_preserves_the_original_query_for_forwarding() {
        let resolver = resolver();
        let mut request = query("Unlisted.invalid", RecordType::A);
        let original = request.clone();
        let Some(Continue((question, _))) = prepare_udp(&resolver, &mut request) else {
            panic!("expected an upstream query");
        };
        assert_eq!(question.to_bytes().unwrap(), original);
        assert_eq!(request, original);
        resolver.set_module_hosts([(
            "unlisted.invalid".into(),
            vec![HostValue::parse("192.0.2.9")],
        )]);
        assert!(matches!(
            prepare_udp(&resolver, &mut request),
            Some(Break(()))
        ));
        assert_eq!(request, regular_answer(&resolver, &original));
    }

    #[test]
    fn udp_hosts_rejects_malformed_labels_and_non_questions() {
        let resolver = resolver();
        for (offset, value) in [
            (2, 0x80),
            (5, 0),
            (12, 0xc0),
            (12, 64),
            (12, 0),
            (13, b'.'),
            (13, b'-'),
            (13, 0xff),
        ] {
            let mut request = query("name.example", RecordType::A);
            request[offset] = value;
            let original = request.clone();
            assert!(answer_udp_addresses(&resolver, &mut request).is_none());
            assert_eq!(request, original);
        }
    }

    #[cfg(feature = "embed")]
    #[test]
    fn udp_hosts_notifies_active_observer_once() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        let resolver = resolver();
        let calls = Arc::new(AtomicUsize::new(0));
        let observed = calls.clone();
        resolver.set_query_observer(Some(Arc::new(move |record| {
            assert_eq!(record.message.unwrap().answers.len(), 3);
            observed.fetch_add(1, Ordering::Relaxed);
        })));
        let mut request = query("host.example", RecordType::A);
        assert!(matches!(
            prepare_udp(&resolver, &mut request),
            Some(Break(()))
        ));
        assert_eq!(calls.load(Ordering::Relaxed), 1);
    }

    #[tokio::test]
    async fn udp_inline_fakeip_and_cached_policy_match_regular_exchange() {
        use crate::fakeip::{DEFAULT_FAKEIP_RANGE_V4, FakeIpPool};
        use crate::resolver::NameServer;
        use hickory_proto::rr::{RData, Record};

        let pool = Arc::new(FakeIpPool::new(DEFAULT_FAKEIP_RANGE_V4, 64).unwrap());
        let fakeip_resolver = DnsResolver::new(ResolverConfig {
            mode: DnsMode::FakeIp,
            fakeip_v4: Some(pool),
            fakeip_ttl: 7,
            use_hosts: false,
            ipv6: false,
            ..Default::default()
        });
        for kind in [RecordType::A, RecordType::AAAA] {
            let request = query("App.Example.COM", kind);
            let mut fast_wire = request.clone();
            assert!(matches!(
                prepare_udp(&fakeip_resolver, &mut fast_wire),
                Some(Break(()))
            ));
            let decoded_req = Message::from_bytes(&request).unwrap();
            let full = fakeip_resolver.exchange(&decoded_req).await.unwrap();
            assert_eq!(fast_wire, full.to_bytes().unwrap());
        }

        // Cached policy hit must also answer inline, while rcode:// policy bypasses cache.
        let upstream = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let server = NameServer::parse(&upstream.local_addr().unwrap().to_string()).unwrap();
        let rcode = NameServer::parse("rcode://refused").unwrap();
        let mut cfg = ResolverConfig {
            mode: DnsMode::Normal,
            nameservers: vec![server.clone()],
            use_hosts: false,
            ipv6: false,
            ..Default::default()
        };
        cfg.add_policy("+.policy.test", vec![server]).unwrap();
        cfg.add_policy("blocked.policy.test", vec![rcode]).unwrap();
        let policy_resolver = DnsResolver::new(cfg);

        let raw = query("api.policy.test", RecordType::A);
        let req = Message::from_bytes(&raw).unwrap();
        let question = req.queries[0].clone();
        let mut upstream_resp = Message::response(req.id, OpCode::Query);
        upstream_resp.metadata.recursion_available = true;
        upstream_resp.add_query(question.clone());
        upstream_resp.add_answer(Record::from_rdata(
            question.name().clone(),
            120,
            RData::A(std::net::Ipv4Addr::new(198, 51, 100, 9).into()),
        ));
        let reply = async {
            let mut buf = [0; 512];
            let (_, peer) = upstream.recv_from(&mut buf).await.unwrap();
            upstream
                .send_to(&upstream_resp.to_bytes().unwrap(), peer)
                .await
                .unwrap();
        };
        let (res, ()) = tokio::join!(policy_resolver.exchange(&req), reply);
        res.unwrap();

        let mut fast_wire = raw.clone();
        assert!(matches!(
            prepare_udp(&policy_resolver, &mut fast_wire),
            Some(Break(()))
        ));
        let parsed = Message::from_bytes(&fast_wire).unwrap();
        assert_eq!(parsed.answers.len(), 1);

        // rcode://refused domain must not be answered as a normal cache hit.
        let mut refused_wire = query("blocked.policy.test", RecordType::A);
        let Some(Continue((refused_q, pending))) = prepare_udp(&policy_resolver, &mut refused_wire)
        else {
            panic!("rcode policy must go through full service");
        };
        let refused_resp = answer_query(&policy_resolver, &refused_q, pending).await;
        assert_eq!(refused_resp.metadata.response_code, ResponseCode::Refused);
    }
}
