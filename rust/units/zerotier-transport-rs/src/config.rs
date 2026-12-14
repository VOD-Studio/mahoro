// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

use std::fmt::{self, Write};
use std::io;
use std::net::IpAddr;
use std::str::FromStr;
use std::sync::Arc;

use unicode_general_category::get_general_category;

use crate::{DEFAULT_TCP_FALLBACK_RELAY, Dialer};

#[derive(Clone, Debug, Default)]
pub struct Interface {
    pub name: String,
    pub up: bool,
    pub loopback: bool,
    pub addresses: Vec<IpAddr>,
}

pub type InterfaceProvider = Arc<dyn Fn() -> io::Result<Vec<Interface>> + Send + Sync>;
pub type LogFunc = Arc<dyn Fn(LogLevel, &str) + Send + Sync>;

#[derive(Clone, Copy, Default, Debug, Eq, PartialEq)]
pub enum LogLevel {
    #[default]
    Debug,
    Info,
    Unknown(u8),
}

impl From<u8> for LogLevel {
    fn from(value: u8) -> Self {
        match value {
            0 => Self::Debug,
            1 => Self::Info,
            n => Self::Unknown(n),
        }
    }
}

impl fmt::Display for LogLevel {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Debug => f.write_str("debug"),
            Self::Info => f.write_str("info"),
            Self::Unknown(n) => write!(f, "log-level({n})"),
        }
    }
}

impl FromStr for LogLevel {
    type Err = io::Error;
    fn from_str(value: &str) -> io::Result<Self> {
        match value {
            "debug" => Ok(Self::Debug),
            "info" => Ok(Self::Info),
            _ => Err(invalid(format!(
                "invalid ZeroTier transport log level {}",
                quote(value)
            ))),
        }
    }
}

#[derive(Clone, Copy, Default, Debug, Eq, PartialEq)]
pub enum TcpFallbackMode {
    #[default]
    Auto,
    Force,
    Disabled,
    Unknown(u8),
}

impl From<u8> for TcpFallbackMode {
    fn from(value: u8) -> Self {
        match value {
            0 => Self::Auto,
            1 => Self::Force,
            2 => Self::Disabled,
            n => Self::Unknown(n),
        }
    }
}

impl fmt::Display for TcpFallbackMode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Auto => f.write_str("auto"),
            Self::Force => f.write_str("force"),
            Self::Disabled => f.write_str("disable"),
            Self::Unknown(n) => write!(f, "unknown({n})"),
        }
    }
}

impl FromStr for TcpFallbackMode {
    type Err = io::Error;
    fn from_str(value: &str) -> io::Result<Self> {
        match value {
            "" | "auto" => Ok(Self::Auto),
            "force" => Ok(Self::Force),
            "disable" => Ok(Self::Disabled),
            _ => Err(invalid(format!(
                "invalid ZeroTier TCP fallback mode {}; expected auto, force, or disable",
                quote(value)
            ))),
        }
    }
}

#[derive(Clone, Default)]
pub struct Config {
    pub dialer: Option<Arc<dyn Dialer>>,
    pub interfaces: Option<InterfaceProvider>,
    pub interface_name: String,
    pub shared_udp: bool,
    pub require_shared_udp: bool,
    /// Zero requests a dynamically selected port.
    pub primary_port: i64,
    /// Minus one disables the secondary pair, zero requests automatic rotation.
    pub secondary_port: i64,
    pub tcp_fallback_mode: TcpFallbackMode,
    pub tcp_fallback_relay: String,
    pub log: Option<LogFunc>,
}

impl Config {
    pub fn validate(&self) -> io::Result<()> {
        if self.dialer.is_none() {
            return Err(invalid("nil ZeroTier physical transport dialer"));
        }
        if self.require_shared_udp && !self.shared_udp {
            return Err(invalid("required ZeroTier shared UDP sockets are disabled"));
        }
        if self.require_shared_udp && self.tcp_fallback_mode == TcpFallbackMode::Force {
            return Err(invalid(
                "required ZeroTier shared UDP sockets conflict with forced TCP fallback",
            ));
        }
        if !(0..=65535).contains(&self.primary_port) {
            return Err(invalid("ZeroTier primary port must be between 0 and 65535"));
        }
        if !(-1..=65535).contains(&self.secondary_port) {
            return Err(invalid(
                "ZeroTier secondary port must be between -1 and 65535",
            ));
        }
        if self.primary_port != 0 && self.secondary_port == self.primary_port {
            return Err(invalid("ZeroTier primary and secondary ports must differ"));
        }
        if matches!(self.tcp_fallback_mode, TcpFallbackMode::Unknown(_)) {
            return Err(invalid("invalid ZeroTier TCP fallback mode"));
        }
        relay_address(self.relay()).map(|_| ())
    }

    pub fn relay(&self) -> &str {
        if self.tcp_fallback_relay.is_empty() {
            DEFAULT_TCP_FALLBACK_RELAY
        } else {
            &self.tcp_fallback_relay
        }
    }
}

// Go's SplitHostPort validates brackets before parsing the numeric port.
// A bracketed DNS name is allowed and the original spelling reaches the dialer.
pub(super) fn relay_address(address: &str) -> io::Result<(&str, u16)> {
    let failure = |reason: &str| {
        invalid(format!(
            "invalid ZeroTier TCP fallback relay: address {address}: {reason}"
        ))
    };
    let missing = || failure("missing port in address");
    let colons = || failure("too many colons in address");
    let (host, port) = address.rsplit_once(':').ok_or_else(missing)?;
    let (host, rest) = if let Some(bracketed) = address.strip_prefix('[') {
        let (inner, rest) = bracketed
            .split_once(']')
            .ok_or_else(|| failure("missing ']' in address"))?;
        if !rest.starts_with(':') {
            return Err(missing());
        }
        if rest.len() != port.len() + 1 {
            return Err(colons());
        }
        (inner, rest)
    } else {
        if host.contains(':') {
            return Err(colons());
        }
        (host, address)
    };
    if host.contains('[') || port.contains('[') {
        return Err(failure("unexpected '[' in address"));
    }
    if rest.contains(']') {
        return Err(failure("unexpected ']' in address"));
    }
    if !host.is_empty()
        && port.bytes().all(|b| b.is_ascii_digit())
        && let Ok(n @ 1..) = port.parse::<u16>()
    {
        return Ok((host, n));
    }
    Err(invalid(
        "invalid ZeroTier TCP fallback relay: relay host and port must be non-zero",
    ))
}

fn invalid(message: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, message.into())
}

// strconv.Quote includes printable combining marks and escapes Unicode separators.
fn quote(value: &str) -> String {
    let mut out = String::from("\"");
    for c in value.chars() {
        match c {
            '\x07' => out.push_str("\\a"),
            '\x08' => out.push_str("\\b"),
            '\x0b' => out.push_str("\\v"),
            '\x0c' => out.push_str("\\f"),
            '\n' | '\t' | '\r' | '"' | '\\' => out.extend(c.escape_debug()),
            '\x00'..='\x1f' | '\x7f' => {
                let _ = write!(out, "\\x{:02x}", u32::from(c));
            }
            ' ' => out.push(' '),
            c if get_general_category(c)
                .abbreviation()
                .starts_with(['Z', 'C']) =>
            {
                let code = u32::from(c);
                if code <= 0xffff {
                    let _ = write!(out, "\\u{code:04x}");
                } else {
                    let _ = write!(out, "\\U{code:08x}");
                }
            }
            _ => out.push(c),
        }
    }
    out.push('"');
    out
}
