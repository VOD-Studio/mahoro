use std::borrow::Cow;
use std::future::poll_fn;
use std::io;
use std::task::Poll;

use bytes::Bytes;
use h3::client::{RequestStream, SendRequest};
use h3::ext::Protocol;
use http::{Method, Request, StatusCode, Uri};
use percent_encoding::{AsciiSet, NON_ALPHANUMERIC, percent_decode_str, percent_encode};
use quinn_jls::{Connection, Endpoint, SendDatagramError, VarInt};
use quinn_proto_jls::coding::Codec;
use tokio::io::{AsyncRead, AsyncReadExt};

use super::h3::{H3Reader, content_length};
use super::{
    ConnectUriParts, connect_uri_parts, internet_checksum, prepare_packet, read_varint,
    valid_ip_packet, valid_percent_escapes,
};
use crate::hysteria2::http3::{Http3Connection, Open, Transmit};

const ROUTE_ADVERTISEMENT: [u8; 46] = [
    3, 44, // capsule type and length
    4, 0, 0, 0, 0, 255, 255, 255, 255, 0, // all IPv4 addresses and protocols
    6, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 255, 255, 255, 255, 255, 255, 255, 255, 255,
    255, 255, 255, 255, 255, 255, 255, 0,
];

// The characters Go's URL.EscapedPath leaves unescaped when it rebuilds a path.
const PATH_ESCAPE: &AsciiSet = &NON_ALPHANUMERIC
    .remove(b'-')
    .remove(b'.')
    .remove(b'_')
    .remove(b'~')
    .remove(b'$')
    .remove(b'&')
    .remove(b'+')
    .remove(b',')
    .remove(b'/')
    .remove(b':')
    .remove(b';')
    .remove(b'=')
    .remove(b'@');

fn h3_connect_uri(uri: &str) -> io::Result<Uri> {
    if uri
        .bytes()
        .any(|byte| byte.is_ascii_control() || byte == b' ')
    {
        return Err(io::Error::other("invalid character in URI"));
    }
    let (scheme, tail) = uri
        .split_once("://")
        .ok_or_else(|| io::Error::other("extended CONNECT requires an absolute URI"))?;
    let ConnectUriParts { host, port, suffix } = connect_uri_parts(uri, scheme, tail)?;
    let authority = if port.is_empty() {
        host
    } else {
        Cow::Owned(format!("{host}:{port}"))
    };
    let suffix = suffix.split_once('#').map_or(suffix, |(base, _)| base);
    let (path, query) = suffix.split_at(suffix.find('?').unwrap_or(suffix.len()));
    if !valid_percent_escapes(path) {
        return Err(io::Error::other("invalid URI path escape"));
    }
    let path = if path.is_empty() {
        Cow::Borrowed("/")
    } else if path
        .bytes()
        .all(|byte| byte.is_ascii_alphanumeric() || b"-._~!$%&'()*+,/:;=@[]".contains(&byte))
    {
        Cow::Borrowed(path)
    } else {
        let decoded: Vec<_> = percent_decode_str(path).collect();
        Cow::Owned(percent_encode(&decoded, PATH_ESCAPE).to_string())
    };
    Uri::builder()
        .scheme(scheme.to_ascii_lowercase().as_str())
        .authority(authority.as_ref())
        .path_and_query(format!("{path}{query}"))
        .build()
        .map_err(io::Error::other)
}

/// Establish Cloudflare's extended CONNECT and advertise both IP address families.
pub async fn connect_h3_ip(
    endpoint: Endpoint,
    connection: Connection,
    uri: &str,
) -> io::Result<(H3IpControl, H3IpDatagrams)> {
    if uri.contains('{') {
        return Err(io::Error::other(
            "connect-ip: IP flow forwarding not supported",
        ));
    }
    let uri = h3_connect_uri(uri)
        .map_err(|error| io::Error::other(format!("connect-ip: failed to parse URI: {error}")))?;
    let request = Request::builder()
        .method(Method::CONNECT)
        .uri(uri)
        .header("capsule-protocol", "?1")
        .extension(Protocol::CF_CONNECT_IP)
        .body(())
        .map_err(io::Error::other)?;

    let (mut driver, mut sender) = h3::client::builder()
        .enable_datagram(true)
        .send_datagram_00(true)
        .build(Http3Connection::new(connection.clone()))
        .await
        .map_err(io::Error::other)?;

    let enabled = poll_fn(|cx| match driver.poll_close(cx) {
        Poll::Ready(error) => Poll::Ready(Err(io::Error::other(error))),
        Poll::Pending => driver.peer_settings().map_or(Poll::Pending, |settings| {
            Poll::Ready(Ok(settings.enable_datagram()))
        }),
    })
    .await?;
    if !enabled {
        return Err(io::Error::other(
            "connect-ip: server didn't enable datagrams",
        ));
    }

    let (stream, length) = tokio::select! {
        error = driver.wait_idle() => return Err(io::Error::other(error)),
        result = async {
            let mut stream = sender.send_request(request).await.map_err(io::Error::other)?;
            let response = stream.recv_response().await.map_err(io::Error::other)?;
            let status = response.status();
            if !status.is_success() {
                return Err(io::Error::other(format!("connect-ip: server responded with {}", status.as_u16())));
            }
            stream.send_data(Bytes::from_static(&ROUTE_ADVERTISEMENT)).await.map_err(io::Error::other)?;
            if status != StatusCode::OK {
                return Err(io::Error::other(format!("failed to dial connect-ip: {status}")));
            }
            Ok((stream, content_length(response.headers())?))
        } => result?,
    };
    let quarter_stream_id = VarInt::from_u64(stream.id().index()).map_err(io::Error::other)?;
    let (send, receive) = stream.split();
    Ok((
        H3IpControl {
            connection: connection.clone(),
            driver,
            receive: H3Reader::new(receive, length),
            _send: send,
            _sender: sender,
            _endpoint: endpoint,
        },
        H3IpDatagrams {
            connection,
            quarter_stream_id,
        },
    ))
}

/// Keeps the request and HTTP/3 control streams open for the IP tunnel.
pub struct H3IpControl {
    connection: Connection,
    driver: h3::client::Connection<Http3Connection, Bytes>,
    receive: H3Reader,
    _send: RequestStream<Transmit, Bytes>,
    _sender: SendRequest<Open, Bytes>,
    _endpoint: Endpoint,
}

impl H3IpControl {
    pub async fn wait_closed(&mut self) -> io::Result<()> {
        tokio::select! {
            error = self.driver.wait_idle() => Err(io::Error::other(error)),
            result = read_capsules(&mut self.receive) => result,
        }
    }
}

impl Drop for H3IpControl {
    fn drop(&mut self) {
        self.connection.close(0u32.into(), b"client closed");
    }
}

async fn read_capsules(reader: &mut (impl AsyncRead + Unpin)) -> io::Result<()> {
    loop {
        let kind = read_varint(reader).await?.into_inner();
        let length = read_varint(reader).await?.into_inner();
        let mut body = reader.take(length);
        match kind {
            1 | 2 => {
                while body.limit() > 0 {
                    let _request_id = read_varint(&mut body).await?;
                    let width = ip_width(body.read_u8().await?)?;
                    body.read_exact(&mut [0u8; 16][..width]).await?;
                    if usize::from(body.read_u8().await?) > 8 * width {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "invalid CONNECT-IP prefix length",
                        ));
                    }
                }
                if kind == 2 {
                    return Err(io::Error::other(
                        "connect-ip: address request not yet supported",
                    ));
                }
            }
            3 => {
                while body.limit() > 0 {
                    let width = ip_width(body.read_u8().await?)?;
                    let (mut start, mut end) = ([0u8; 16], [0u8; 16]);
                    body.read_exact(&mut start[..width]).await?;
                    body.read_exact(&mut end[..width]).await?;
                    let _protocol = body.read_u8().await?;
                    if start > end {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "invalid CONNECT-IP route range",
                        ));
                    }
                }
            }
            _ => {
                let copied = tokio::io::copy(&mut body, &mut tokio::io::sink()).await?;
                if copied != length {
                    return Err(io::ErrorKind::UnexpectedEof.into());
                }
            }
        }
    }
}

fn ip_width(version: u8) -> io::Result<usize> {
    match version {
        4 => Ok(4),
        6 => Ok(16),
        _ => Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid CONNECT-IP address family",
        )),
    }
}

/// QUIC datagrams associated with the extended CONNECT request stream.
pub struct H3IpDatagrams {
    connection: Connection,
    quarter_stream_id: VarInt,
}

impl H3IpDatagrams {
    pub async fn receive_packet(&self) -> io::Result<Vec<u8>> {
        loop {
            let mut packet = self
                .connection
                .read_datagram()
                .await
                .map_err(io::Error::other)?;
            if VarInt::decode(&mut packet).ok() == Some(self.quarter_stream_id)
                && VarInt::decode(&mut packet).ok() == Some(VarInt::from_u32(0))
                && valid_ip_packet(&packet)
            {
                return Ok(packet.to_vec());
            }
        }
    }

    /// Returns a Packet Too Big message for the local stack when the datagram exceeds the path MTU.
    pub async fn send_packet(&self, packet: &mut [u8]) -> io::Result<Option<Vec<u8>>> {
        if !valid_ip_packet(packet) || !prepare_packet(packet) {
            return Ok(None);
        }
        let mut wire = Vec::with_capacity(VarInt::MAX_SIZE + 1 + packet.len());
        self.quarter_stream_id.encode(&mut wire);
        wire.push(0); // CONNECT-IP context ID
        wire.extend_from_slice(packet);
        match self.connection.send_datagram_wait(Bytes::from(wire)).await {
            Ok(()) => Ok(None),
            Err(SendDatagramError::TooLarge) => Ok(Some(packet_too_big(packet))),
            Err(error) => Err(io::Error::other(error)),
        }
    }
}

fn packet_too_big(packet: &[u8]) -> Vec<u8> {
    const ADVERTISED_MTU: u16 = 1280;
    if packet[0] >> 4 == 4 {
        let quote = &packet[..packet.len().min(28)];
        let mut reply = vec![0; 28 + quote.len()];
        let total_length = reply.len() as u16;
        reply[0] = 0x45;
        reply[2..4].copy_from_slice(&total_length.to_be_bytes());
        reply[8] = 64;
        reply[9] = 1;
        reply[12..16].copy_from_slice(&packet[16..20]);
        reply[16..20].copy_from_slice(&packet[12..16]);
        let header_checksum = internet_checksum(&[&reply[..20]]);
        reply[10..12].copy_from_slice(&header_checksum.to_be_bytes());
        reply[20] = 3;
        reply[21] = 4;
        reply[26..28].copy_from_slice(&ADVERTISED_MTU.to_be_bytes());
        reply[28..].copy_from_slice(quote);
        let checksum = internet_checksum(&[&reply[20..]]);
        reply[22..24].copy_from_slice(&checksum.to_be_bytes());
        reply
    } else {
        let quote = &packet[..packet.len().min(1232)];
        let length = 8 + quote.len();
        let mut reply = vec![0; 40 + length];
        reply[0] = 0x60;
        reply[4..6].copy_from_slice(&(length as u16).to_be_bytes());
        reply[6] = 58;
        reply[7] = 64;
        reply[8..24].copy_from_slice(&packet[24..40]);
        reply[24..40].copy_from_slice(&packet[8..24]);
        reply[40] = 2;
        reply[44..48].copy_from_slice(&u32::from(ADVERTISED_MTU).to_be_bytes());
        reply[48..].copy_from_slice(quote);
        let checksum = internet_checksum(&[
            &reply[8..40],
            &(length as u32).to_be_bytes(),
            &[0, 0, 0, 58],
            &reply[40..],
        ]);
        reply[42..44].copy_from_slice(&checksum.to_be_bytes());
        reply
    }
}

#[cfg(test)]
mod tests {
    use super::packet_too_big;

    #[test]
    fn packet_too_big_matches_go_wire_bytes() {
        // These vectors come from the fixed connect-ip-go composeICMPTooLargePacket at MTU 1280.
        let vectors = [
            (
                "4500003c000000003f061852c0a801010808080800112233445566778899aabb",
                "45000038000000004001a90c08080808c0a801010304bc9c000005004500003c000000003f061852c0a80101080808080011223344556677",
            ),
            (
                "600000000008113f20010db8000000000000000000000001000100020003000400000000000000050011223344556677",
                "6000000000383a400001000200030004000000000000000520010db800000000000000000000000102005ea300000500600000000008113f20010db8000000000000000000000001000100020003000400000000000000050011223344556677",
            ),
        ];
        for (packet, expected) in vectors {
            assert_eq!(
                packet_too_big(&hex::decode(packet).unwrap()),
                hex::decode(expected).unwrap()
            );
        }
    }
}
