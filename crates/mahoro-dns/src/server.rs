//! DNS over UDP and TCP for the daemon's configured listener.

use std::io;
use std::sync::Arc;
use std::time::Duration;

use hickory_proto::op::{Edns, Header, Message, MessageType, OpCode, Query, ResponseCode};
use hickory_proto::rr::Name;
use hickory_proto::serialize::binary::{
    BinDecodable, BinDecoder, BinEncodable, BinEncoder, DecodeError,
};
use mahoro_common::buffer_pool::PooledBuffer;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::task::JoinSet;
use tokio::time::timeout;

use crate::resolver::{DEFAULT_DNS_TIMEOUT, DnsResolver};

const MAX_UDP_QUERIES: usize = 256;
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
    let mut buffer = PooledBuffer::new(u16::MAX as usize);
    let mut queries = JoinSet::new();
    let result = tokio::select! {
        biased;
        _ = stop => Ok(()),
        result = async {
            loop {
                while queries.try_join_next().is_some() {}
                tokio::select! {
                    biased;
                    result = socket.recv_from(&mut buffer) => {
                        let (size, peer) = match result {
                            Ok(received) => received,
                            // Windows reports ICMP port-unreachable on a previous send_to as WSAECONNRESET.
                            Err(error) if error.kind() == io::ErrorKind::ConnectionReset => continue,
                            Err(error) => return Err(error),
                        };
                        let resolver = resolver();
                        match try_answer_udp_sync(&resolver, &buffer[..size]) {
                            UdpSyncOutcome::Drop => continue,
                            UdpSyncOutcome::Reply(wire) => {
                                match socket.try_send_to(&wire, peer) {
                                    Ok(_) => {}
                                    Err(err) if err.kind() == io::ErrorKind::WouldBlock => {
                                        let _ = socket.send_to(&wire, peer).await;
                                    }
                                    Err(_) => {}
                                }
                                continue;
                            }
                            UdpSyncOutcome::Async(query) => {
                                if queries.len() >= MAX_UDP_QUERIES {
                                    continue;
                                }
                                let sock = Arc::clone(&socket);
                                queries.spawn(async move {
                                    if let Some(wire) = answer_query(&resolver, &query, true).await {
                                        let _ = sock.send_to(&wire, peer).await;
                                    }
                                });
                            }
                        }
                    }
                    _ = queries.join_next(), if !queries.is_empty() => {}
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
            let mut wire = PooledBuffer::new(usize::from(size));
            stream.read_exact(&mut wire).await?;
            Ok::<_, io::Error>(wire)
        })
        .await??;
        let Some(response) = answer(&resolver(), &wire, false).await else {
            return Ok(());
        };
        drop(wire);
        let size = u16::try_from(response.len()).map_err(io::Error::other)?;
        timeout(DEFAULT_DNS_TIMEOUT, async {
            stream.write_u16(size).await?;
            stream.write_all(&response).await
        })
        .await??;
    }
}

enum UdpSyncOutcome {
    Drop,
    Reply(Vec<u8>),
    Async(Message),
}

fn try_answer_udp_sync(resolver: &DnsResolver, wire: &[u8]) -> UdpSyncOutcome {
    let Ok(query) = Message::from_bytes(wire) else {
        return UdpSyncOutcome::Drop;
    };
    if query.metadata.message_type == MessageType::Response {
        return UdpSyncOutcome::Drop;
    }
    let invalid = if query.metadata.op_code != OpCode::Query {
        Some(ResponseCode::NotImp)
    } else if query.queries.len() != 1 {
        Some(ResponseCode::FormErr)
    } else {
        None
    };
    let mut response = if let Some(code) = invalid {
        error_response(&query, code)
    } else {
        match resolver.try_exchange_hosts_sync(&query) {
            Ok(Some(response)) => response,
            Ok(None) => return UdpSyncOutcome::Async(query),
            Err(_) => error_response(&query, ResponseCode::ServFail),
        }
    };
    add_edns(&query, &mut response);
    match encode(&response, Some(query.max_payload())) {
        Ok(wire) => UdpSyncOutcome::Reply(wire),
        Err(_) => UdpSyncOutcome::Drop,
    }
}

async fn answer_query(resolver: &DnsResolver, query: &Message, udp: bool) -> Option<Vec<u8>> {
    let mut response = match resolver.exchange(query).await {
        Ok(response) => response,
        Err(_) => error_response(query, ResponseCode::ServFail),
    };
    add_edns(query, &mut response);
    encode(&response, udp.then(|| query.max_payload())).ok()
}

async fn answer(resolver: &DnsResolver, wire: &[u8], udp: bool) -> Option<Vec<u8>> {
    let query = Message::from_bytes(wire).ok()?;
    if query.metadata.message_type == MessageType::Response {
        return None;
    }
    let invalid = if query.metadata.op_code != OpCode::Query {
        Some(ResponseCode::NotImp)
    } else if query.queries.len() != 1 {
        Some(ResponseCode::FormErr)
    } else {
        None
    };
    let mut response = if let Some(code) = invalid {
        error_response(&query, code)
    } else {
        match resolver.exchange(&query).await {
            Ok(response) => response,
            Err(_) => error_response(&query, ResponseCode::ServFail),
        }
    };
    add_edns(&query, &mut response);
    encode(&response, udp.then(|| query.max_payload())).ok()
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
    response.queries.extend(query.queries.first().cloned());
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
    let mut encoder = BinEncoder::new(&mut wire);
    if let Some(max_size) = max_size {
        encoder.set_max_size(max_size);
    }
    response.emit(&mut encoder)?;
    Ok(wire)
}

fn error_response(query: &Message, code: ResponseCode) -> Message {
    let mut response = Message::error_msg(query.metadata.id, query.metadata.op_code, code);
    response.metadata.recursion_desired = query.metadata.recursion_desired;
    response.queries.extend(query.queries.first().cloned());
    response
}
