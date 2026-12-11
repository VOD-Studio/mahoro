//! MASQUE transports.

mod h3;
mod h3_ip;

pub use self::h3::{H3Client, H3Tunnel, quic_endpoint_config};
pub use self::h3_ip::{H3IpControl, H3IpDatagrams, connect_h3_ip};

use std::{borrow::Cow, io};

use h2::ext::ConnectAuthority;
use http::{Method, Request, StatusCode, Uri, Version};
use percent_encoding::percent_decode_str;
use quinn_jls::VarInt;
use quinn_proto_jls::coding::Codec;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use url::{ParseError, Url};

use crate::h2stream::{Http2Stream, connect_request};

const DATAGRAM: VarInt = VarInt::from_u32(0);
const MAX_IP_PACKET: u64 = u16::MAX as u64 + 40;

/// Formats the logical CONNECT authority independently of the proxy's dial address.
pub fn h2_connect_authority(uri: &str) -> io::Result<String> {
    if uri.contains('{') {
        return Err(io::Error::other(
            "connect-ip: IP flow forwarding not supported",
        ));
    }
    let Some((scheme, tail)) = uri.split_once("://") else {
        let url = Url::parse(uri).map_err(io::Error::other)?;
        let host = url
            .host_str()
            .ok_or_else(|| io::Error::other("connect-ip: missing URI host"))?;
        return Ok(format!("{host}:{}", url.port().unwrap_or(443)));
    };
    let ConnectUriParts { host, port, .. } = connect_uri_parts(uri, scheme, tail)?;
    if port.is_empty() {
        // Go's URL.Hostname strips IPv6 brackets before adding the default port.
        let host = host
            .strip_prefix('[')
            .and_then(|literal| literal.strip_suffix(']'))
            .unwrap_or(&host);
        return Ok(format!("{host}:443"));
    }
    Ok(format!("{host}:{port}"))
}

struct ConnectUriParts<'a> {
    host: Cow<'a, str>,
    port: &'a str,
    suffix: &'a str,
}

fn connect_uri_parts<'a>(
    uri: &str,
    scheme: &str,
    tail: &'a str,
) -> io::Result<ConnectUriParts<'a>> {
    let (authority, suffix) = tail.split_at(tail.find(['/', '?', '#']).unwrap_or(tail.len()));
    let (userinfo, authority) = authority
        .rfind('@')
        .map_or(("", authority), |index| authority.split_at(index + 1));
    let (original_host, port) = authority
        .rsplit_once(':')
        .filter(|(_, port)| port.bytes().all(|byte| byte.is_ascii_digit()))
        .unwrap_or((authority, ""));
    let scoped_host = original_host
        .strip_prefix('[')
        .and_then(|host| host.strip_suffix(']'))
        .and_then(|host| host.split_once("%25"));
    let url = Url::parse(uri)
        .or_else(|error| {
            if !matches!(
                error,
                ParseError::InvalidPort | ParseError::InvalidIpv6Address
            ) {
                return Err(error);
            }
            // Validate the URL with the scope and logical port omitted.
            let host = scoped_host.map_or(Cow::Borrowed(original_host), |(address, _)| {
                Cow::Owned(format!("[{address}]"))
            });
            Url::parse(&format!("{scheme}://{userinfo}{host}{suffix}"))
        })
        .map_err(io::Error::other)?;
    let normalized_host = url
        .host_str()
        .ok_or_else(|| io::Error::other("connect-ip: missing URI host"))?;
    let host = if let Some((address, zone)) = scoped_host {
        Cow::Owned(format!("[{address}%{}]", decode_ipv6_zone(zone)?))
    } else if original_host.is_empty()
        || !original_host.is_ascii()
        || original_host.contains(['%', '\\'])
    {
        Cow::Owned(normalized_host.to_owned())
    } else {
        Cow::Borrowed(original_host)
    };
    Ok(ConnectUriParts { host, port, suffix })
}

fn valid_percent_escapes(component: &str) -> bool {
    component.split('%').skip(1).all(|escape| {
        escape
            .as_bytes()
            .get(..2)
            .is_some_and(|pair| pair.iter().all(u8::is_ascii_hexdigit))
    })
}

fn decode_ipv6_zone(zone: &str) -> io::Result<Cow<'_, str>> {
    let invalid = || io::Error::other("connect-ip: invalid IPv6 zone");
    if !valid_percent_escapes(zone) {
        return Err(invalid());
    }
    let zone = percent_decode_str(zone)
        .decode_utf8()
        .map_err(|_| invalid())?;
    if zone.is_empty()
        || !zone
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"!$%&()*+,-.:;='[]_~".contains(&byte))
    {
        return Err(invalid());
    }
    Ok(zone)
}

pub async fn connect_h2(
    io: impl AsyncRead + AsyncWrite + Unpin + Send + 'static,
    authority: &str,
) -> io::Result<Http2Stream> {
    let request = Request::builder()
        .method(Method::CONNECT)
        .version(Version::HTTP_2)
        .header("user-agent", "")
        .header("cf-connect-proto", "cf-connect-ip")
        .header("pq-enabled", "false");
    let request = match authority.parse::<Uri>() {
        Ok(uri) => request.uri(uri),
        Err(error) => request
            .extension(ConnectAuthority::ipv6(authority).ok_or_else(|| io::Error::other(error))?),
    };
    let request = request.body(()).map_err(io::Error::other)?;
    let (status, stream) = connect_request(io, request).await?;
    if !status.is_success() {
        return Err(io::Error::other(format!(
            "failed to dial connect-ip over HTTP/2: connect-ip: server responded with {}",
            status.as_u16(),
        )));
    }
    if status != StatusCode::OK {
        return Err(io::Error::other(format!(
            "failed to dial connect-ip: {status}"
        )));
    }
    Ok(stream)
}

pub async fn receive_packet(reader: &mut (impl AsyncRead + Unpin)) -> io::Result<Vec<u8>> {
    loop {
        let kind = read_varint(reader).await?;
        let length = read_varint(reader).await?.into_inner();
        if kind != DATAGRAM || length > MAX_IP_PACKET {
            let copied = tokio::io::copy(&mut reader.take(length), &mut tokio::io::sink()).await?;
            if copied != length {
                return Err(io::ErrorKind::UnexpectedEof.into());
            }
            continue;
        }
        let mut packet = vec![0; length as usize];
        reader.read_exact(&mut packet).await?;
        if valid_ip_packet(&packet) {
            return Ok(packet);
        }
    }
}

pub async fn send_packet(
    writer: &mut (impl AsyncWrite + Unpin),
    packet: &mut [u8],
) -> io::Result<()> {
    if !prepare_packet(packet) {
        return Ok(());
    }
    let mut capsule = Vec::with_capacity(2 * VarInt::MAX_SIZE + packet.len());
    DATAGRAM.encode(&mut capsule);
    VarInt::from_u64(packet.len() as u64)
        .map_err(io::Error::other)?
        .encode(&mut capsule);
    capsule.extend_from_slice(packet);
    writer.write_all(&capsule).await
}

fn prepare_packet(packet: &mut [u8]) -> bool {
    match (packet.first().map(|byte| byte >> 4), packet.len()) {
        (None, _) => true,
        (Some(4), 20..) if packet[8] > 1 => {
            packet[8] -= 1;
            packet[10..12].fill(0);
            let checksum = internet_checksum(&[&packet[..20]]);
            packet[10..12].copy_from_slice(&checksum.to_be_bytes());
            true
        }
        (Some(6), 40..) if packet[7] > 1 => {
            packet[7] -= 1;
            true
        }
        _ => false,
    }
}

fn valid_ip_packet(packet: &[u8]) -> bool {
    matches!(
        (packet.first().map(|b| b >> 4), packet.len()),
        (Some(4), 20..) | (Some(6), 40..)
    )
}

// All parts except the last end on a 16-bit boundary.
fn internet_checksum(parts: &[&[u8]]) -> u16 {
    let mut sum = 0u32;
    for part in parts {
        let (words, tail) = part.as_chunks::<2>();
        sum += words
            .iter()
            .map(|word| u32::from(u16::from_be_bytes(*word)))
            .sum::<u32>();
        if let [last] = tail {
            sum += u32::from(*last) << 8;
        }
    }
    while sum >> 16 != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

async fn read_varint(reader: &mut (impl AsyncRead + Unpin)) -> io::Result<VarInt> {
    let first = reader.read_u8().await?;
    let length = 1 << (first >> 6);
    let mut encoded = [first; VarInt::MAX_SIZE];
    reader.read_exact(&mut encoded[1..length]).await?;
    Ok(VarInt::decode(&mut &encoded[..length]).expect("complete QUIC varint"))
}

#[cfg(test)]
mod tests {
    use super::h2_connect_authority;

    #[test]
    fn h2_connect_authority_rejects_malformed_scopes_and_ports() {
        for uri in [
            "https://[fe80::42%25]",
            "https://[fe80::42%25eth%2z]",
            "https://[fe80::42%25eth%0a]",
            "https://[fe80::42%25eth0]:65536x",
            "https://masque.example.test:65536x",
        ] {
            assert!(h2_connect_authority(uri).is_err(), "{uri}");
        }
    }
}
