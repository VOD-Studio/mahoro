use serde::{Deserialize, Serialize};

#[derive(Clone, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(default)]
pub struct Config {
    pub key: String,
    pub crypt: String,
    pub mode: String,
    pub conn: i64,
    #[serde(rename = "autoexpire")]
    pub auto_expire: i64,
    #[serde(rename = "scavengettl")]
    pub scavenge_ttl: i64,
    pub mtu: i64,
    #[serde(rename = "ratelimit")]
    pub rate_limit: i64,
    #[serde(rename = "sndwnd")]
    pub snd_wnd: i64,
    #[serde(rename = "rcvwnd")]
    pub rcv_wnd: i64,
    #[serde(rename = "datashard")]
    pub data_shard: i64,
    #[serde(rename = "parityshard")]
    pub parity_shard: i64,
    pub dscp: i64,
    #[serde(rename = "nocomp")]
    pub no_comp: bool,
    #[serde(rename = "acknodelay")]
    pub ack_no_delay: bool,
    #[serde(rename = "nodelay")]
    pub no_delay: i64,
    pub interval: i64,
    pub resend: i64,
    #[serde(rename = "nc")]
    pub no_congestion: i64,
    #[serde(rename = "sockbuf")]
    pub sock_buf: i64,
    #[serde(rename = "smuxver")]
    pub smux_ver: i64,
    #[serde(rename = "smuxbuf")]
    pub smux_buf: i64,
    #[serde(rename = "framesize")]
    pub frame_size: i64,
    #[serde(rename = "streambuf")]
    pub stream_buf: i64,
    #[serde(rename = "keepalive")]
    pub keep_alive: i64,
}

impl Config {
    /// Apply the transport defaults and mode overrides before creating a session.
    pub fn fill_defaults(&mut self) {
        if self.key.is_empty() {
            self.key = "it's a secrect".into();
        }
        if self.crypt.is_empty() {
            self.crypt = "aes".into();
        }
        if self.mode.is_empty() {
            self.mode = "fast".into();
        }

        for (value, default) in [
            (&mut self.conn, 1),
            (&mut self.scavenge_ttl, 600),
            (&mut self.mtu, 1350),
            (&mut self.snd_wnd, 128),
            (&mut self.rcv_wnd, 512),
            (&mut self.data_shard, 10),
            (&mut self.parity_shard, 3),
            (&mut self.interval, 50),
            (&mut self.sock_buf, 4_194_304),
            (&mut self.smux_ver, 1),
            (&mut self.smux_buf, 4_194_304),
            (&mut self.frame_size, 8192),
            (&mut self.stream_buf, 2_097_152),
            (&mut self.keep_alive, 10),
        ] {
            if *value == 0 {
                *value = default;
            }
        }

        let preset = match self.mode.as_str() {
            "normal" => Some((0, 40)),
            "fast" => Some((0, 30)),
            "fast2" => Some((1, 20)),
            "fast3" => Some((1, 10)),
            _ => None,
        };
        if let Some((no_delay, interval)) = preset {
            self.no_delay = no_delay;
            self.interval = interval;
            self.resend = 2;
            self.no_congestion = 1;
        }

        self.smux_ver = self.smux_ver.min(2);
    }
}
