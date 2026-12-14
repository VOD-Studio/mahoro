// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

use std::{
    collections::HashSet,
    fmt::{self, Write},
    str::FromStr,
    time::Duration,
};
use unicode_general_category::get_general_category;

// Text decoders reject unknown values. Diagnostics for numeric codes still
// include the original byte, as in the Go String and MarshalText methods.
macro_rules! named_codes {
    ($kind:ident, $label:literal, $first:ident=$name:literal, $($variant:ident=$code:literal => $text:literal),+) => {
        #[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
        pub enum $kind {
            #[default]
            $first,
            $($variant,)+
            Unknown(u8),
        }
        impl From<u8> for $kind {
            fn from(code: u8) -> Self {
                match code { 0=>Self::$first, $($code=>Self::$variant,)+ other=>Self::Unknown(other) }
            }
        }
        impl fmt::Display for $kind {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                match self {
                    Self::$first => f.write_str($name),
                    $(Self::$variant => f.write_str($text),)+
                    Self::Unknown(code) => write!(f, concat!($label,"({})"),code),
                }
            }
        }
        impl $kind {
            fn named(name:&str) -> Option<Self> {
                match name { $name=>Some(Self::$first), $($text=>Some(Self::$variant),)+ _=>None }
            }
        }
    };
}

named_codes!(Policy, "bonding-policy", None="none",
    ActiveBackup=1=>"active-backup", Broadcast=2=>"broadcast",
    BalanceRoundRobin=3=>"balance-rr", BalanceXor=4=>"balance-xor", BalanceAware=5=>"balance-aware");
named_codes!(LinkSelectMethod, "bonding-link-select-method", Always="always",
    Better=1=>"better", Failure=2=>"failure", Optimize=3=>"optimize");
named_codes!(LinkMode, "bonding-link-mode", Primary="primary", Spare=1=>"spare");

impl FromStr for Policy {
    type Err = String;
    fn from_str(text: &str) -> Result<Self, String> {
        if text.is_empty() {
            return Ok(Self::None);
        }
        Self::named(text).ok_or_else(|| "unknown ZeroTier bonding policy".into())
    }
}

impl FromStr for LinkSelectMethod {
    type Err = String;
    fn from_str(text: &str) -> Result<Self, String> {
        if text.is_empty() {
            return Ok(Self::Always);
        }
        Self::named(text).ok_or_else(|| "unknown ZeroTier bonding link select method".into())
    }
}

impl FromStr for LinkMode {
    type Err = String;
    fn from_str(text: &str) -> Result<Self, String> {
        Self::named(text)
            .ok_or_else(|| format!("invalid ZeroTier bonding link mode {}", quote(text)))
    }
}

// Go's %q keeps Unicode letters, marks, numbers, punctuation and symbols.
fn quote(text: &str) -> String {
    let mut s = String::from("\"");
    for c in text.chars() {
        match c {
            '"' | '\\' => {
                s.push('\\');
                s.push(c);
            }
            '\x07' => s.push_str("\\a"),
            '\x08' => s.push_str("\\b"),
            '\t' => s.push_str("\\t"),
            '\n' => s.push_str("\\n"),
            '\x0b' => s.push_str("\\v"),
            '\x0c' => s.push_str("\\f"),
            '\r' => s.push_str("\\r"),
            ' '..='~' => s.push(c),
            _ if c.is_ascii() => {
                let _ = write!(s, "\\x{:02x}", c as u32);
            }
            _ if matches!(
                get_general_category(c).abbreviation().as_bytes()[0],
                b'C' | b'Z'
            ) =>
            {
                if c <= '\u{ffff}' {
                    let _ = write!(s, "\\u{:04x}", c as u32);
                } else {
                    let _ = write!(s, "\\U{:08x}", c as u32);
                }
            }
            _ => s.push(c),
        }
    }
    s.push('"');
    s
}

#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct Quality<T = Duration> {
    pub latency_max: T,
    pub jitter_max: T,
    pub packet_loss_max: f64,
    pub packet_error_max: f64,
    pub latency_weight: f64,
    pub jitter_weight: f64,
    pub packet_loss_weight: f64,
    pub packet_error_weight: f64,
}

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct Link {
    pub name: String,
    pub local_sockets: Vec<i64>,
    pub capacity: u32,
    pub ip_preference: u8,
    pub mode: LinkMode,
    pub failover_to: String,
    pub disabled: bool,
}

/// Use signed nanoseconds when parsing an untrusted Go configuration.
/// Runtime options use Duration and own all link data.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Options<T = Duration> {
    pub failover_interval: T,
    pub up_delay: T,
    pub down_delay: T,
    pub packets_per_link: Option<i64>,
    pub link_select_method: LinkSelectMethod,
    pub quality: Quality<T>,
    pub links: Vec<Link>,
}

impl<T> Options<T> {
    fn map_times<U>(self, convert: impl Fn(T) -> U) -> Options<U> {
        let q = self.quality;
        Options {
            failover_interval: convert(self.failover_interval),
            up_delay: convert(self.up_delay),
            down_delay: convert(self.down_delay),
            packets_per_link: self.packets_per_link,
            link_select_method: self.link_select_method,
            quality: Quality {
                latency_max: convert(q.latency_max),
                jitter_max: convert(q.jitter_max),
                packet_loss_max: q.packet_loss_max,
                packet_error_max: q.packet_error_max,
                latency_weight: q.latency_weight,
                jitter_weight: q.jitter_weight,
                packet_loss_weight: q.packet_loss_weight,
                packet_error_weight: q.packet_error_weight,
            },
            links: self.links,
        }
    }
}

impl Options {
    pub fn normalize(self) -> Result<Self, String> {
        self.map_times(|d| i64::try_from(d.as_nanos()).unwrap_or(-1))
            .normalize_nanos()
    }
}

impl Options<i64> {
    pub fn normalize_nanos(mut self) -> Result<Options, String> {
        if self.failover_interval == 0 {
            self.failover_interval = 5_000_000_000;
        }
        if self.failover_interval < 500_000_000 {
            return Err("ZeroTier bonding failover interval must be at least 500ms".into());
        }
        if self.up_delay < 0 || self.down_delay < 0 {
            return Err("ZeroTier bonding delays must not be negative".into());
        }
        if !(0..=65535).contains(self.packets_per_link.get_or_insert(64)) {
            return Err("ZeroTier bonding packets per link must be between 0 and 65535".into());
        }
        if matches!(self.link_select_method, LinkSelectMethod::Unknown(_)) {
            return Err("invalid ZeroTier bonding link select method".into());
        }
        let q = &mut self.quality;
        if q.latency_max == 0 {
            q.latency_max = 500_000_000;
        }
        if q.jitter_max == 0 {
            q.jitter_max = 100_000_000;
        }
        if q.packet_loss_max == 0.0 {
            q.packet_loss_max = 0.001;
        }
        if q.packet_error_max == 0.0 {
            q.packet_error_max = 0.0001;
        }
        let total =
            q.latency_weight + q.jitter_weight + q.packet_loss_weight + q.packet_error_weight;
        if total == 0.0 {
            q.latency_weight = 0.25;
            q.jitter_weight = 0.25;
            q.packet_loss_weight = 0.25;
            q.packet_error_weight = 0.25;
        } else if (total - 1.0).abs() > 0.01
            || q.latency_weight < 0.0
            || q.jitter_weight < 0.0
            || q.packet_loss_weight < 0.0
            || q.packet_error_weight < 0.0
        {
            return Err("ZeroTier bonding quality weights must be non-negative and total 1".into());
        }
        if q.latency_max <= 0
            || q.jitter_max <= 0
            || q.packet_loss_max <= 0.0
            || q.packet_error_max <= 0.0
        {
            return Err("ZeroTier bonding quality limits must be positive".into());
        }
        let mut names = HashSet::new();
        let mut sockets = HashSet::new();
        for link in &mut self.links {
            link.name = link.name.trim().to_owned();
        }
        for link in &self.links {
            if link.name.is_empty() || link.local_sockets.is_empty() {
                return Err("ZeroTier bonding links require a name and local sockets".into());
            }
            if !names.insert(link.name.as_str()) {
                return Err("duplicate ZeroTier bonding link name".into());
            }
            if !matches!(link.ip_preference, 0 | 4 | 6 | 46 | 64) {
                return Err(
                    "ZeroTier bonding link IP preference must be 0, 4, 6, 46, or 64".into(),
                );
            }
            if matches!(link.mode, LinkMode::Unknown(_)) {
                return Err("invalid ZeroTier bonding link mode".into());
            }
            if link.mode == LinkMode::Spare && !link.failover_to.is_empty() {
                return Err("a spare ZeroTier bonding link cannot define failover-to".into());
            }
            if link
                .local_sockets
                .iter()
                .any(|&socket| !sockets.insert(socket))
            {
                return Err("a ZeroTier local socket belongs to multiple bonding links".into());
            }
        }
        if self
            .links
            .iter()
            .any(|link| !link.failover_to.is_empty() && !names.contains(link.failover_to.as_str()))
        {
            return Err("ZeroTier bonding failover-to references an unknown link".into());
        }
        Ok(self.map_times(|ns| Duration::from_nanos(ns as u64)))
    }
}
