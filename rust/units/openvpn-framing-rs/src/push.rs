//! Configuration received from the OpenVPN control channel.

mod stream;

use std::net::IpAddr;
use std::{fmt, io};

use base64::Engine;
use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD};
use ipnet::{IpNet, Ipv4Net};
pub use stream::PushStream;

pub const PEER_ID_UNSET: u32 = 0x00ff_ffff;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DnsServer {
    pub address: IpAddr,
    pub scope: Option<String>,
}

impl fmt::Display for DnsServer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.address.fmt(f)?;
        if let Some(scope) = &self.scope {
            write!(f, "%{scope}")?;
        }
        Ok(())
    }
}

#[derive(Clone)]
pub struct PushReply {
    pub prefixes: Vec<IpNet>,
    pub routes: Vec<IpNet>,
    pub dns: Vec<DnsServer>,
    pub peer_id: u32,
    pub redirect: bool,
    pub block_ipv6: bool,
    pub data_ciphers: Vec<String>,
    pub cipher: String,
    pub continuation: u8,
    auth_token_user: Vec<u8>,
    auth_token: String,
}

impl PushReply {
    /// Parses a complete PUSH_REPLY with at least one assigned address.
    pub fn parse(message: &str) -> io::Result<Self> {
        let reply = Self::parse_segment(message)?;
        if reply.prefixes.is_empty() {
            return Err(invalid("openvpn push reply missing ifconfig address"));
        }
        Ok(reply)
    }

    /// Parses a PUSH_REPLY segment, including continuation segments without addresses.
    pub fn parse_segment(message: &str) -> io::Result<Self> {
        let message = message.trim_end_matches('\0');
        if !message.starts_with("PUSH_REPLY") {
            return Err(invalid("unexpected openvpn push message"));
        }
        let mut reply = Self {
            prefixes: Vec::new(),
            routes: Vec::new(),
            dns: Vec::new(),
            peer_id: PEER_ID_UNSET,
            redirect: false,
            block_ipv6: false,
            data_ciphers: Vec::new(),
            cipher: String::new(),
            continuation: 0,
            auth_token_user: Vec::new(),
            auth_token: String::new(),
        };
        for option in message.split(',') {
            reply.apply_option(option)?;
        }
        Ok(reply)
    }

    pub fn auth_token(&self) -> Option<(&[u8], &str)> {
        (!self.auth_token.is_empty()).then_some((&self.auth_token_user, &self.auth_token))
    }

    pub(crate) fn merge_segment(&mut self, next: Self) {
        append_unique(&mut self.prefixes, next.prefixes);
        append_unique(&mut self.routes, next.routes);
        append_unique(&mut self.dns, next.dns);
        append_unique(&mut self.data_ciphers, next.data_ciphers);
        if next.peer_id != PEER_ID_UNSET {
            self.peer_id = next.peer_id;
        }
        if !next.cipher.is_empty() {
            self.cipher = next.cipher;
        }
        self.redirect |= next.redirect;
        self.block_ipv6 |= next.block_ipv6;
        self.continuation = next.continuation;
        if !next.auth_token_user.is_empty() {
            self.auth_token_user = next.auth_token_user;
        }
        if !next.auth_token.is_empty() {
            self.auth_token = next.auth_token;
        }
    }

    fn apply_option(&mut self, option: &str) -> io::Result<()> {
        let mut fields = option.split_whitespace();
        match (fields.next(), fields.next(), fields.next()) {
            (Some("ifconfig"), Some(address), Some(mask)) => {
                self.prefixes.push(ipv4_prefix(address, mask, true)?);
            }
            (Some("ifconfig-ipv6"), Some(address), _) => {
                let prefix = address.parse().map_err(|error| {
                    invalid(format!("parse pushed ipv6 address {address:?}: {error}"))
                })?;
                self.prefixes.push(prefix);
            }
            (Some("route"), Some(address), Some(mask)) => {
                self.routes.extend(ipv4_prefix(address, mask, false));
            }
            (Some("route-ipv6"), Some(prefix), _) => {
                self.routes.extend(prefix.parse::<IpNet>());
            }
            (Some("dhcp-option"), Some("DNS"), Some(address)) => {
                self.dns.extend(dns_server(address));
            }
            (Some("peer-id"), Some(id), _) => {
                self.peer_id = id
                    .parse::<u32>()
                    .ok()
                    .filter(|id| *id <= PEER_ID_UNSET)
                    .ok_or_else(|| invalid(format!("invalid pushed peer-id {id:?}")))?;
            }
            (Some("redirect-gateway"), _, _) => self.redirect = true,
            (Some("block-ipv6"), _, _) => self.block_ipv6 = true,
            (Some("data-ciphers" | "ncp-ciphers"), Some(ciphers), _) => {
                self.data_ciphers.extend(
                    ciphers
                        .split(':')
                        .map(str::trim)
                        .filter(|cipher| !cipher.is_empty())
                        .map(str::to_owned),
                );
            }
            (Some("cipher"), Some(cipher), _) => self.cipher = cipher.to_owned(),
            (Some("auth-token"), Some(token), _) => self.auth_token = token.to_owned(),
            (Some("auth-token-user"), Some(user), _) => {
                self.auth_token_user = STANDARD
                    .decode(user)
                    .or_else(|_| STANDARD_NO_PAD.decode(user))
                    .map_err(|error| invalid(format!("decode auth-token-user: {error}")))?;
            }
            (Some("push-continuation"), Some(value), None) => {
                self.continuation = value
                    .parse::<u8>()
                    .ok()
                    .filter(|count| *count <= 2)
                    .ok_or_else(|| invalid(format!("invalid push-continuation {value:?}")))?;
            }
            (Some("push-continuation"), _, _) => return Err(invalid("invalid push-continuation")),
            _ => {}
        }
        Ok(())
    }
}

fn append_unique<T: PartialEq>(previous: &mut Vec<T>, next: Vec<T>) {
    if previous.is_empty() {
        *previous = next;
    } else {
        for item in next {
            if !previous.contains(&item) {
                previous.push(item);
            }
        }
    }
}

fn ipv4_prefix(address: &str, mask: &str, allow_peer_address: bool) -> io::Result<IpNet> {
    let address = address
        .parse()
        .map_err(|error| invalid(format!("invalid pushed IPv4 address: {error}")))?;
    let mask = mask
        .parse()
        .map_err(|error| invalid(format!("invalid pushed IPv4 mask: {error}")))?;
    match Ipv4Net::with_netmask(address, mask) {
        Ok(prefix) => Ok(IpNet::V4(prefix)),
        Err(_) if allow_peer_address => Ok(IpNet::from(IpAddr::V4(address))),
        Err(error) => Err(invalid(format!("invalid pushed IPv4 mask: {error}"))),
    }
}

fn dns_server(input: &str) -> Option<DnsServer> {
    let (literal, scope) = match input.split_once('%') {
        Some((literal, scope)) if !scope.is_empty() => (literal, Some(scope.to_owned())),
        Some(_) => return None,
        None => (input, None),
    };
    let address: IpAddr = literal.parse().ok()?;
    if scope.is_some() && address.is_ipv4() {
        return None;
    }
    Some(DnsServer { address, scope })
}

fn invalid(message: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message.into())
}
