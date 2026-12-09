use std::io;
use std::num::NonZeroU64;
use std::sync::Arc;
use std::time::Duration;

use mahoro_common::bandwidth::parse_bandwidth;
use quinn_jls::{Connection, RecvStream, SendStream};
use quinn_proto_jls::congestion::{BrutalConfig, ControllerSwitch};
use tokio::io::AsyncReadExt;
use tokio::time::timeout;

use super::{CongestionOptions, EXTENSION, EXTENSION_BRUTAL, verify_early_peer};

const VERSION: u8 = 1;
const RX_AUTO: u8 = 1;
const RX_BYTES: u16 = 8;
const MAX_PAYLOAD: u16 = 64;
const HEADER_SIZE: usize = 4;
const NEGOTIATION_TIMEOUT: Duration = Duration::from_secs(10);

#[derive(Debug, Clone, Copy)]
pub struct ClientBandwidth {
    send: u64,
    receive: u64,
    automatic: CongestionOptions,
}

impl ClientBandwidth {
    pub fn from_config(up: &str, down: &str, cwnd: i64, profile: &str) -> Self {
        Self {
            send: parse_bandwidth(up),
            receive: parse_bandwidth(down),
            automatic: CongestionOptions::automatic_bbr(cwnd, profile),
        }
    }

    pub fn enabled(self) -> bool {
        self.send != 0 || self.receive != 0
    }

    fn send_rate(self, peer_receive: u64, flags: u8) -> Option<NonZeroU64> {
        let rate = if peer_receive == 0 {
            self.send
        } else {
            self.send.min(peer_receive)
        };
        NonZeroU64::new(rate).filter(|_| flags & RX_AUTO == 0)
    }

    pub(super) async fn negotiate(
        self,
        connection: Connection,
        early: bool,
        control: ControllerSwitch,
    ) -> io::Result<()> {
        let (mut send, mut receive) = timeout(NEGOTIATION_TIMEOUT, connection.open_bi())
            .await?
            .map_err(io::Error::other)?;
        let (peer_receive, flags) = timeout(NEGOTIATION_TIMEOUT, async {
            const PREFIX_SIZE: usize = 1 + size_of::<u64>();
            let mut request = [0; PREFIX_SIZE + HEADER_SIZE + RX_BYTES as usize];
            request[0] = EXTENSION;
            request[1..PREFIX_SIZE].copy_from_slice(&EXTENSION_BRUTAL.to_be_bytes());
            request[PREFIX_SIZE..].copy_from_slice(&frame(self.receive, 0));
            send.write_all(&request).await.map_err(io::Error::other)?;
            let reply = read_receive_bandwidth(&mut receive).await?;
            if early {
                verify_early_peer(&connection).await?;
            }
            Ok::<_, io::Error>(reply)
        })
        .await??;

        if let Some(rate) = self.send_rate(peer_receive, flags) {
            control.select(Arc::new(BrutalConfig::new(rate)));
        } else {
            self.automatic.select(&control);
        }
        let _ = send.finish();
        Ok(())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ServerBandwidth {
    send: u64,
    receive: u64,
    ignore_client_bandwidth: bool,
    automatic: CongestionOptions,
}

impl ServerBandwidth {
    pub fn from_config(
        up: &str,
        down: &str,
        ignore_client_bandwidth: bool,
        cwnd: i64,
        profile: &str,
    ) -> Self {
        Self {
            send: parse_bandwidth(up),
            receive: parse_bandwidth(down),
            ignore_client_bandwidth,
            automatic: CongestionOptions::automatic_bbr(cwnd, profile),
        }
    }

    fn send_rate(&self, client_receive: u64) -> Option<NonZeroU64> {
        if self.ignore_client_bandwidth && self.receive == 0 {
            return None;
        }
        let rate = if self.send == 0 {
            client_receive
        } else {
            self.send.min(client_receive)
        };
        NonZeroU64::new(rate)
    }
}

pub(super) struct BrutalServer {
    pub(super) bandwidth: ServerBandwidth,
    pub(super) control: ControllerSwitch,
}

impl BrutalServer {
    pub(super) async fn negotiate(
        &self,
        mut send: SendStream,
        mut receive: RecvStream,
    ) -> io::Result<()> {
        let (client_receive, _) = read_receive_bandwidth(&mut receive).await?;
        if self.bandwidth.ignore_client_bandwidth
            && self.bandwidth.receive != 0
            && client_receive == 0
        {
            return send.finish().map_err(io::Error::other);
        }
        let flags = if let Some(send_rate) = self.bandwidth.send_rate(client_receive) {
            self.control.select(Arc::new(BrutalConfig::new(send_rate)));
            0
        } else {
            self.bandwidth.automatic.select(&self.control);
            RX_AUTO
        };
        send.write_all(&frame(self.bandwidth.receive, flags))
            .await
            .map_err(io::Error::other)?;
        send.finish().map_err(io::Error::other)
    }
}

fn frame(receive: u64, flags: u8) -> [u8; HEADER_SIZE + RX_BYTES as usize] {
    let mut result = [0; HEADER_SIZE + RX_BYTES as usize];
    result[0] = VERSION;
    result[1] = flags;
    result[2..HEADER_SIZE].copy_from_slice(&RX_BYTES.to_be_bytes());
    result[HEADER_SIZE..].copy_from_slice(&receive.to_be_bytes());
    result
}

async fn read_receive_bandwidth(stream: &mut RecvStream) -> io::Result<(u64, u8)> {
    let mut header = [0; HEADER_SIZE];
    AsyncReadExt::read_exact(stream, &mut header).await?;
    if header[0] != VERSION {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "shadowquic: unsupported brutal negotiation version",
        ));
    }
    let length = u16::from_be_bytes([header[2], header[3]]);
    if !(RX_BYTES..=MAX_PAYLOAD).contains(&length) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "shadowquic: invalid brutal negotiation",
        ));
    }
    let mut payload = [0; MAX_PAYLOAD as usize];
    AsyncReadExt::read_exact(stream, &mut payload[..usize::from(length)]).await?;
    let receive = u64::from_be_bytes(
        payload[..RX_BYTES as usize]
            .try_into()
            .expect("bandwidth field"),
    );
    Ok((receive, header[1]))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn outbound_negotiation_uses_the_local_and_peer_limits() {
        let client = ClientBandwidth::from_config("250 KBps", "8 Mbps", 0, "");
        assert!(client.enabled());
        assert_eq!(client.receive, 1_000_000);
        for (peer, flags, expected) in [
            (0, 0, Some(250_000)),
            (1_000_000, 0, Some(250_000)),
            (128_000, 0, Some(128_000)),
            (128_000, 0x80, Some(128_000)),
            (128_000, RX_AUTO | 0x80, None),
        ] {
            assert_eq!(client.send_rate(peer, flags).map(NonZeroU64::get), expected);
        }
        let download_only = ClientBandwidth::from_config("0 Mbps", "8 Mbps", 0, "");
        assert!(download_only.enabled());
        assert_eq!(download_only.send_rate(128_000, 0), None);
        assert!(!ClientBandwidth::from_config("0 Mbps", "invalid", 0, "").enabled());
    }
}
