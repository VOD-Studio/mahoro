use std::fmt;
use std::num::NonZeroU16;
use std::time::Duration;

use kcptun_rs::Config;
use kcptun_rs::fec::DATA_OVERHEAD;
use kcptun_rs::packet::PlaintextEnvelope;
use mahoro_common::structure::{DynValue, StructureDecoder};
use mahoro_transport::smux::{KeepAlive, ReceiveBufferLimit, SessionOptions, Version};

const DEFAULT_IDLE_TIMEOUT: u64 = 30;

#[derive(Clone, PartialEq, Eq)]
pub struct NamedKcptun {
    config: Config,
    binary_key: Option<Vec<u8>>,
}

impl fmt::Debug for NamedKcptun {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("NamedKcptun")
            .field("crypt", &self.config.crypt)
            .field("mode", &self.config.mode)
            .finish_non_exhaustive()
    }
}

pub struct KcptunServerOptions {
    pub key: Vec<u8>,
    pub crypt: &'static str,
    pub fec: Option<(usize, usize)>,
    pub mtu: u16,
    pub send_window: u16,
    pub receive_window: u16,
    pub no_delay: bool,
    pub fast_resend: u32,
    pub congestion_control: bool,
    pub ack_no_delay: bool,
    pub interval_ms: u32,
    pub send_rate_bytes_per_second: u32,
    pub sock_buf: usize,
    pub dscp: u8,
    pub no_comp: bool,
    pub smux: SessionOptions,
}

impl NamedKcptun {
    pub(super) fn decode(value: Option<&DynValue>) -> Result<Option<Self>, String> {
        let fields = match value {
            None | Some(DynValue::Null) => return Ok(None),
            Some(DynValue::Map(fields)) => StructureDecoder::new_proxy_or_inbound(fields),
            Some(_) => return Err("'kcp-tun' expected a map".to_owned()),
        };
        let decode_error = |error| format!("kcp-tun: {error}");
        let number = |key| {
            fields
                .get_i64_opt(key)
                .map(Option::unwrap_or_default)
                .map_err(decode_error)
        };
        let flag = |key| {
            fields
                .get_bool_opt(key)
                .map(Option::unwrap_or_default)
                .map_err(decode_error)
        };
        let text = |key| {
            fields
                .get_string_opt(key)
                .map(Option::unwrap_or_default)
                .map_err(decode_error)
        };
        let enable = flag("enable")?;
        let (key, binary_key) = match fields.get("key") {
            Some(DynValue::ByteString(key)) => (String::new(), Some(key.clone())),
            _ => (text("key")?, None),
        };
        let config = Config {
            key,
            crypt: text("crypt")?,
            mode: text("mode")?,
            conn: number("conn")?,
            auto_expire: number("autoexpire")?,
            scavenge_ttl: number("scavengettl")?,
            mtu: number("mtu")?,
            rate_limit: number("ratelimit")?,
            snd_wnd: number("sndwnd")?,
            rcv_wnd: number("rcvwnd")?,
            data_shard: number("datashard")?,
            parity_shard: number("parityshard")?,
            dscp: number("dscp")?,
            no_comp: flag("nocomp")?,
            ack_no_delay: flag("acknodelay")?,
            no_delay: number("nodelay")?,
            interval: number("interval")?,
            resend: number("resend")?,
            no_congestion: number("nc")?,
            sock_buf: number("sockbuf")?,
            smux_ver: number("smuxver")?,
            smux_buf: number("smuxbuf")?,
            frame_size: number("framesize")?,
            stream_buf: number("streambuf")?,
            keep_alive: number("keepalive")?,
        };
        Ok(enable.then_some(Self { config, binary_key }))
    }

    pub fn server_options(&self) -> Result<KcptunServerOptions, String> {
        let mut config = self.config.clone();
        config.fill_defaults();
        let unavailable = |setting| format!("Shadowsocks kcp-tun {setting} is unavailable");
        let version = match config.smux_ver {
            1 => Version::V1,
            2 => Version::V2,
            _ => return Err(unavailable("SMUX version")),
        };
        let crypt = match config.crypt.as_str() {
            "null" => "null",
            "none" => "none",
            "aes-128" => "aes-128",
            "aes-192" => "aes-192",
            "tea" | "xor" | "blowfish" | "twofish" | "cast5" | "3des" | "xtea" | "salsa20"
            | "aes-128-gcm" => return Err(unavailable("cipher")),
            _ => "aes",
        };
        let key = self
            .binary_key
            .clone()
            .filter(|key| !key.is_empty())
            .unwrap_or_else(|| config.key.into_bytes());
        let fec = if config.data_shard > 0 && config.parity_shard > 0 {
            if config.data_shard.saturating_add(config.parity_shard) > 256 {
                return Err(unavailable("FEC shard count"));
            }
            Some((config.data_shard as usize, config.parity_shard as usize))
        } else {
            None
        };
        let mtu = u16::try_from(config.mtu.min(1500)).map_err(|_| unavailable("MTU"))?;
        let overhead = PlaintextEnvelope::from_crypt(crypt).unwrap_or(PlaintextEnvelope::None);
        let fec_overhead = if fec.is_some() { DATA_OVERHEAD } else { 0 };
        if overhead
            .kcp_mtu(mtu)
            .is_none_or(|size| size < 50 + fec_overhead)
        {
            return Err(unavailable("MTU"));
        }
        let interval_ms = if config.interval < 0 {
            100
        } else {
            config.interval.clamp(10, 5000) as u32
        };
        let kcp_window = |size, name| {
            u16::try_from(if size <= 0 { 32 } else { size }).map_err(|_| unavailable(name))
        };
        let send_window = kcp_window(config.snd_wnd, "send window")?;
        let receive_window = kcp_window(config.rcv_wnd, "receive window")?;
        let keep_alive = u64::try_from(config.keep_alive).map_err(|_| unavailable("keepalive"))?;
        let idle_timeout = if keep_alive >= DEFAULT_IDLE_TIMEOUT {
            keep_alive
                .checked_mul(3)
                .ok_or_else(|| unavailable("keepalive"))?
        } else {
            DEFAULT_IDLE_TIMEOUT
        };
        let keep_alive = KeepAlive::new(
            Duration::from_secs(keep_alive),
            Duration::from_secs(idle_timeout),
        )
        .map_err(|_| unavailable("keepalive"))?;
        let frame_size = u16::try_from(config.frame_size)
            .ok()
            .and_then(NonZeroU16::new)
            .ok_or_else(|| unavailable("frame size"))?;
        let receive_limit = ReceiveBufferLimit::new(config.smux_buf, config.stream_buf)
            .map_err(|error| format!("Shadowsocks kcp-tun: {error}"))?;
        Ok(KcptunServerOptions {
            key,
            crypt,
            fec,
            mtu,
            send_window,
            receive_window,
            no_delay: config.no_delay > 0,
            fast_resend: config.resend.max(0) as u32,
            congestion_control: config.no_congestion <= 0,
            ack_no_delay: config.ack_no_delay,
            interval_ms,
            send_rate_bytes_per_second: config.rate_limit as u32,
            sock_buf: usize::try_from(config.sock_buf).unwrap_or_default(),
            dscp: config.dscp as u8,
            no_comp: config.no_comp,
            smux: SessionOptions {
                version,
                max_frame_size: frame_size,
                keep_alive: Some(keep_alive),
                receive_limit: Some(receive_limit),
            },
        })
    }
}
