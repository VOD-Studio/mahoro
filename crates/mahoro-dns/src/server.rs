//! DNS over UDP and TCP for the daemon's configured listener.

use std::io;
use std::sync::Arc;
use std::time::Duration;

use hickory_proto::op::{Edns, Message, MessageType, OpCode, ResponseCode};
use hickory_proto::serialize::binary::{BinDecodable, BinEncodable, BinEncoder};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::task::JoinSet;
use tokio::time::timeout;

use crate::resolver::{DEFAULT_DNS_TIMEOUT, DnsResolver};

const MAX_UDP_QUERIES: usize = 256;
const MAX_TCP_CLIENTS: usize = 256;
const TCP_IDLE: Duration = Duration::from_secs(8);
const DEFAULT_EDNS_SIZE: u16 = 1232;

pub async fn serve_udp(
    socket: UdpSocket,
    resolver: impl Fn() -> Arc<DnsResolver>,
) -> io::Result<()> {
    let mut buffer = vec![0; u16::MAX as usize];
    let mut queries = JoinSet::new();
    loop {
        tokio::select! {
            result = socket.recv_from(&mut buffer) => {
                let (size, peer) = result?;
                if queries.len() >= MAX_UDP_QUERIES {
                    continue;
                }
                let wire = buffer[..size].to_vec();
                let resolver = resolver();
                queries.spawn(async move { (peer, answer(&resolver, &wire, true).await) });
            }
            reply = queries.join_next(), if !queries.is_empty() => {
                if let Some(Ok((peer, Some(wire)))) = reply {
                    let _ = socket.send_to(&wire, peer).await;
                }
            }
        }
    }
}

pub async fn serve_tcp(
    listener: TcpListener,
    resolver: impl Fn() -> Arc<DnsResolver> + Clone + Send + 'static,
) -> io::Result<()> {
    let mut clients = JoinSet::new();
    loop {
        tokio::select! {
            result = listener.accept(), if clients.len() < MAX_TCP_CLIENTS => {
                let (stream, _) = result?;
                clients.spawn(tcp_client(stream, resolver.clone()));
            }
            _ = clients.join_next(), if !clients.is_empty() => {}
        }
    }
}

async fn tcp_client(
    mut stream: TcpStream,
    resolver: impl Fn() -> Arc<DnsResolver>,
) -> io::Result<()> {
    loop {
        let wire = timeout(TCP_IDLE, async {
            let size = stream.read_u16().await?;
            let mut wire = vec![0; usize::from(size)];
            stream.read_exact(&mut wire).await?;
            Ok::<_, io::Error>(wire)
        })
        .await??;
        let Some(response) = answer(&resolver(), &wire, false).await else {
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
    if let Some(request_edns) = &query.edns
        && response.edns.is_none()
    {
        let mut edns = Edns::new();
        edns.set_max_payload(DEFAULT_EDNS_SIZE)
            .set_dnssec_ok(request_edns.flags().dnssec_ok);
        response.set_edns(edns);
    }
    let mut wire = Vec::new();
    let mut encoder = BinEncoder::new(&mut wire);
    if udp {
        encoder.set_max_size(query.max_payload());
    }
    response.emit(&mut encoder).ok()?;
    Some(wire)
}

fn error_response(query: &Message, code: ResponseCode) -> Message {
    let mut response = Message::error_msg(query.metadata.id, query.metadata.op_code, code);
    response.metadata.recursion_desired = query.metadata.recursion_desired;
    response.queries.extend(query.queries.first().cloned());
    response
}
