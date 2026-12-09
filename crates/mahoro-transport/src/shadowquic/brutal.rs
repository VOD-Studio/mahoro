use std::io;
use std::num::NonZeroU64;
use std::sync::Arc;

use mahoro_common::bandwidth::parse_bandwidth;
use quinn_jls::{RecvStream, SendStream};
use quinn_proto_jls::congestion::{BrutalConfig, ControllerSwitch};
use tokio::io::AsyncReadExt;

use super::BbrOptions;

const VERSION: u8 = 1;
const RX_AUTO: u8 = 1;
const RX_BYTES: u16 = 8;
const MAX_PAYLOAD: u16 = 64;
const HEADER_SIZE: usize = 4;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ServerBandwidth {
    send: u64,
    receive: u64,
    ignore_client_bandwidth: bool,
    automatic: BbrOptions,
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
            automatic: BbrOptions::automatic(cwnd, profile),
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
