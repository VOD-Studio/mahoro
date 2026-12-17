use std::ffi::c_int;
use std::fmt;

use mahoro_common::structure::DynValue;
use mahoro_kcptun::Config;
use mahoro_kcptun::carrier::{configured_fec_shards, effective_udp_mtu};
use mahoro_kcptun::session::SessionSettings;
use mahoro_transport::smux::KcptunOptions;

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
    pub session: SessionSettings,
    pub send_rate_bytes_per_second: u32,
    pub sock_buf: c_int,
    pub dscp: c_int,
    pub no_comp: bool,
    pub smux: KcptunOptions,
}

impl NamedKcptun {
    pub(super) fn decode(value: Option<&DynValue>) -> Result<Option<Self>, String> {
        super::transport_options::decode(value, "kcp-tun", &["enable"], |options| {
            let enable = options.flag("enable");
            let (key, binary_key) = options.text_or_bytes("key");
            let config = Config {
                key,
                crypt: options.text("crypt"),
                mode: options.text("mode"),
                conn: options.int("conn"),
                auto_expire: options.int("autoexpire"),
                scavenge_ttl: options.int("scavengettl"),
                mtu: options.int("mtu"),
                rate_limit: options.int("ratelimit"),
                snd_wnd: options.int("sndwnd"),
                rcv_wnd: options.int("rcvwnd"),
                data_shard: options.int("datashard"),
                parity_shard: options.int("parityshard"),
                dscp: options.int("dscp"),
                no_comp: options.flag("nocomp"),
                ack_no_delay: options.flag("acknodelay"),
                no_delay: options.int("nodelay"),
                interval: options.int("interval"),
                resend: options.int("resend"),
                no_congestion: options.int("nc"),
                sock_buf: options.int("sockbuf"),
                smux_ver: options.int("smuxver"),
                smux_buf: options.int("smuxbuf"),
                frame_size: options.int("framesize"),
                stream_buf: options.int("streambuf"),
                keep_alive: options.int("keepalive"),
            };
            enable.then_some(Self { config, binary_key })
        })
        .map(Option::flatten)
    }

    pub fn server_options(&self) -> Result<KcptunServerOptions, String> {
        let mut config = self.config.clone();
        config.fill_defaults();
        let session = SessionSettings::configured(&config);
        let unavailable = |setting| format!("Shadowsocks kcp-tun {setting} is unavailable");
        let crypt = match config.crypt.as_str() {
            "null" => "null",
            "none" => "none",
            "aes-128" => "aes-128",
            "aes-192" => "aes-192",
            "aes-128-gcm" => "aes-128-gcm",
            "salsa20" => "salsa20",
            "twofish" => "twofish",
            "3des" => "3des",
            "cast5" => "cast5",
            "blowfish" => "blowfish",
            "xtea" => "xtea",
            "tea" => "tea",
            "xor" => "xor",
            _ => "aes",
        };
        let key = self
            .binary_key
            .clone()
            .filter(|key| !key.is_empty())
            .unwrap_or_else(|| config.key.into_bytes());
        let fec = configured_fec_shards(config.data_shard, config.parity_shard);
        let mtu = effective_udp_mtu(crypt, config.mtu, fec.is_some())
            .ok_or_else(|| unavailable("cipher"))?;
        Ok(KcptunServerOptions {
            key,
            crypt,
            fec,
            mtu,
            session,
            send_rate_bytes_per_second: config.rate_limit as u32,
            sock_buf: config.sock_buf as c_int,
            dscp: config.dscp as c_int,
            no_comp: config.no_comp,
            smux: KcptunOptions {
                version: config.smux_ver,
                keep_alive_seconds: config.keep_alive,
                max_frame_size: config.frame_size,
                receive_buffer: config.smux_buf,
                stream_buffer: config.stream_buf,
            },
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn disabled_kcptun_validates_nested_fields_before_reporting_missing_keys() {
        let value: DynValue =
            serde_json::from_str(r#"{"mtu":"bad","key":false,"nocomp":"bad"}"#).unwrap();
        assert_eq!(
            NamedKcptun::decode(Some(&value)).unwrap_err(),
            concat!(
                "'kcp-tun.key' expected type 'string', got unconvertible type 'bool',",
                "cannot parse 'kcp-tun.mtu' as int: strconv.ParseInt: parsing \"bad\": invalid syntax,",
                "'kcp-tun.nocomp' expected type 'bool', got unconvertible type 'string',",
                "'kcp-tun' has unset fields: enable",
            )
        );
        let value: DynValue = serde_json::from_str(r#"{"enable":false,"crypt":false}"#).unwrap();
        assert_eq!(
            NamedKcptun::decode(Some(&value)).unwrap_err(),
            "'kcp-tun.crypt' expected type 'string', got unconvertible type 'bool'"
        );
    }

    #[test]
    fn kcptun_preserves_binary_keys_and_weak_integer_decoding() {
        let mut value: DynValue = serde_json::from_str(r#"{"enable":true,"mtu":"0x500"}"#).unwrap();
        let DynValue::Map(fields) = &mut value else {
            unreachable!()
        };
        fields.insert("key".into(), DynValue::ByteString(vec![255, 0, 253]));
        let parsed = NamedKcptun::decode(Some(&value)).unwrap().unwrap();
        assert_eq!(parsed.config.mtu, 1280);
        assert_eq!(parsed.server_options().unwrap().key, vec![255, 0, 253]);
    }
}
