//! Simple-obfs stream transports compatible with mihomo's Shadowsocks plugin.

pub mod http;
pub mod tls;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SimpleObfsMode {
    Http,
    Tls,
}

impl SimpleObfsMode {
    #[must_use]
    pub fn parse(mode: &str) -> Option<Self> {
        match mode {
            "http" => Some(Self::Http),
            "tls" => Some(Self::Tls),
            _ => None,
        }
    }
}
