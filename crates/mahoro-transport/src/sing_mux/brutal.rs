use std::io;

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

/// Configured send and receive bandwidth, in bytes per second.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BrutalRates {
    send: u64,
    receive: u64,
}

impl BrutalRates {
    pub fn new(up: &str, down: &str) -> Self {
        Self {
            send: parse_rate(up),
            receive: parse_rate(down),
        }
    }

    pub(super) async fn negotiate(
        self,
        mut stream: impl AsyncRead + AsyncWrite + Unpin,
    ) -> io::Result<u64> {
        stream.write_u64(self.receive).await?;
        stream.flush().await?;
        if stream.read_u8().await? == 0 {
            let length = read_length(&mut stream).await?;
            let mut text = Vec::new();
            if stream.take(length).read_to_end(&mut text).await? as u64 != length {
                return Err(io::ErrorKind::UnexpectedEof.into());
            }
            return Err(io::Error::other(format!(
                "remote error: {}",
                String::from_utf8_lossy(&text)
            )));
        }
        let server_receive = stream.read_u64().await?;
        let _ = stream.shutdown().await;
        Ok(self.send.min(server_receive))
    }
}

async fn read_length(stream: &mut (impl AsyncRead + Unpin)) -> io::Result<u64> {
    let mut length = 0;
    for shift in (0..64).step_by(7) {
        let byte = stream.read_u8().await?;
        if shift == 63 && byte > 1 {
            break;
        }
        length |= u64::from(byte & 0x7f) << shift;
        if byte < 128 {
            return Ok(length);
        }
    }
    Err(io::Error::new(
        io::ErrorKind::InvalidData,
        "invalid TCP Brutal error length",
    ))
}

fn parse_rate(value: &str) -> u64 {
    if let Ok(mbps) = value.parse::<isize>() {
        return u64::try_from(mbps)
            .unwrap_or_default()
            .wrapping_mul(1_000_000)
            / 8;
    }
    let end = value
        .bytes()
        .position(|byte| !byte.is_ascii_digit())
        .unwrap_or(value.len());
    if end == 0 {
        return 0;
    }
    let (amount, unit) = value.split_at(end);
    let Some(unit) = unit
        .trim_start_matches(|ch: char| ch.is_ascii_whitespace())
        .strip_suffix("ps")
    else {
        return 0;
    };
    let (prefix, bytes) = match unit.as_bytes() {
        [b'b'] => (None, false),
        [b'B'] => (None, true),
        [prefix, b'b'] => (Some(prefix), false),
        [prefix, b'B'] => (Some(prefix), true),
        _ => return 0,
    };
    let scale = match prefix {
        None => 1,
        Some(b'K') => 1_000,
        Some(b'M') => 1_000_000,
        Some(b'G') => 1_000_000_000,
        Some(b'T') => 1_000_000_000_000,
        _ => return 0,
    };
    amount
        .parse::<u64>()
        .unwrap_or(u64::MAX)
        .wrapping_mul(scale)
        / if bytes { 1 } else { 8 }
}

/// Exchanges bandwidth on a sing-mux child and configures its carrier's send rate.
pub async fn exchange_brutal(
    mut io: impl AsyncRead + AsyncWrite + Unpin,
    rates: Option<BrutalRates>,
    configure: impl FnOnce(u64) -> Result<(), String>,
) -> io::Result<()> {
    let peer_receive = io.read_u64().await?;
    let reply = match rates {
        None => Err("brutal is not enabled by the server".to_owned()),
        Some(rates) => configure(rates.send.min(peer_receive))
            .map(|()| rates.receive)
            .map_err(|error| format!("enable TCP Brutal: {error}")),
    };
    let mut response = Vec::new();
    match reply {
        Ok(rate) => {
            response.push(1);
            response.extend_from_slice(&rate.to_be_bytes());
        }
        Err(message) => {
            response.push(0);
            crate::vless::encode_varint(message.len() as u64, &mut response);
            response.extend_from_slice(message.as_bytes());
        }
    }
    io.write_all(&response).await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_mihomo_bandwidth_units() {
        for (input, expected) in [
            ("+12", 1_500_000),
            ("12 MBps", 12_000_000),
            ("500 Kbps", 62_500),
            ("3Gbps", 375_000_000),
            ("9\tTBps", 9_000_000_000_000),
            ("1 TBps ", 0),
            ("18446744073709551616Bps", u64::MAX),
            ("-12", 0),
            ("12mbps", 0),
        ] {
            assert_eq!(parse_rate(input), expected, "{input}");
        }
    }

    #[tokio::test]
    async fn success_caps_the_carrier_rate_and_returns_the_configured_receive_rate() {
        let (mut client, server) = tokio::io::duplex(32);
        client.write_u64(123_456).await.unwrap();
        exchange_brutal(
            server,
            Some(BrutalRates::new("500 KBps", "8 Mbps")),
            |rate| {
                assert_eq!(rate, 123_456);
                Ok(())
            },
        )
        .await
        .unwrap();
        assert_eq!(client.read_u8().await.unwrap(), 1);
        assert_eq!(client.read_u64().await.unwrap(), 1_000_000);
    }
}
