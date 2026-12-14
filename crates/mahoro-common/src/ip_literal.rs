//! IP literal validation with the diagnostics from Go's net/netip parser.

use std::fmt::Write as _;
use std::net::IpAddr;

use super::diagnostic::quote;

type AddressError<'a> = (&'static str, &'a str);

/// Check an IPv4 or IPv6 literal without resolving a hostname.
pub fn validate(address: &str) -> Result<(), String> {
    let result = match address
        .bytes()
        .find(|byte| matches!(byte, b'.' | b':' | b'%'))
    {
        Some(b'.') => validate_ipv4(address),
        Some(b':') => validate_ipv6(address),
        Some(b'%') => Err(("missing IPv6 address", "")),
        _ => Err(("unable to parse IP", "")),
    };
    result.map_err(|(message, remaining)| {
        let mut error = format!("ParseAddr({}): {message}", quote(address));
        if !remaining.is_empty() {
            let _ = write!(error, " (at {})", quote(remaining));
        }
        error
    })
}

/// Describe a rejected prefix using Go's netip.ParsePrefix diagnostics.
#[must_use]
pub fn invalid_prefix(value: &str) -> String {
    let reason = match value.rsplit_once('/') {
        None => "no '/'".to_owned(),
        Some((address, _))
            if address.split_once('%').is_some_and(|(ip, zone)| {
                !zone.is_empty() && ip.parse::<std::net::Ipv6Addr>().is_ok()
            }) =>
        {
            "IPv6 zones cannot be present in a prefix".to_owned()
        }
        Some((address, _)) if address.parse::<IpAddr>().is_err() => validate(address)
            .err()
            .unwrap_or_else(|| format!("ParseAddr({}): unable to parse IP", quote(address))),
        Some((_, bits))
            if bits.parse::<i64>().is_err()
                || (bits.len() > 1 && !matches!(bits.as_bytes()[0], b'1'..=b'9')) =>
        {
            format!("bad bits after slash: {}", quote(bits))
        }
        Some(_) => "prefix length out of range".to_owned(),
    };
    format!("netip.ParsePrefix({}): {reason}", quote(value))
}

fn validate_ipv4(address: &str) -> Result<(), AddressError<'_>> {
    let mut groups = 1;
    let mut length = 0;
    let mut value = 0;
    for (index, byte) in address.bytes().enumerate() {
        match byte {
            b'0'..=b'9' => {
                if length == 1 && value == 0 {
                    return Err(("IPv4 field has octet with leading zero", ""));
                }
                value = value * 10 + u16::from(byte - b'0');
                length += 1;
                if value > 255 {
                    return Err(("IPv4 field has value >255", ""));
                }
            }
            b'.' => {
                if length == 0 || index + 1 == address.len() {
                    return Err(("IPv4 field must have at least one digit", &address[index..]));
                }
                if groups == 4 {
                    return Err(("IPv4 address too long", ""));
                }
                groups += 1;
                length = 0;
                value = 0;
            }
            _ => return Err(("unexpected character", &address[index..])),
        }
    }
    if groups != 4 {
        return Err(("IPv4 address too short", ""));
    }
    Ok(())
}

fn validate_ipv6(address: &str) -> Result<(), AddressError<'_>> {
    let literal = match address.split_once('%') {
        Some((_, "")) => return Err(("zone must be a non-empty string", "")),
        Some((literal, _)) => literal,
        None => address,
    };
    let mut compressed = literal.starts_with("::");
    let mut remaining = literal.strip_prefix("::").unwrap_or(literal);
    let mut groups = 0;
    while groups < 8 && !remaining.is_empty() {
        let digits = remaining.bytes().take_while(u8::is_ascii_hexdigit).count();
        match digits {
            0 => {
                return Err((
                    "each colon-separated field must have at least one digit",
                    remaining,
                ));
            }
            1..=4 => {}
            _ => return Err(("each group must have 4 or less digits", remaining)),
        }
        let suffix = &remaining[digits..];
        if suffix.starts_with('.') {
            if !compressed && groups != 6 {
                return Err((
                    "embedded IPv4 address must replace the final 2 fields of the address",
                    remaining,
                ));
            }
            if groups > 6 {
                return Err((
                    "too many hex fields to fit an embedded IPv4 at the end of the address",
                    remaining,
                ));
            }
            validate_ipv4(remaining)?;
            groups += 2;
            remaining = "";
            break;
        }
        groups += 1;
        if suffix.is_empty() {
            remaining = "";
            break;
        }
        let Some(after_colon) = suffix.strip_prefix(':') else {
            return Err(("unexpected character, want colon", suffix));
        };
        if after_colon.is_empty() {
            return Err(("colon must be followed by more characters", suffix));
        }
        remaining = if let Some(after_double_colon) = after_colon.strip_prefix(':') {
            if compressed {
                return Err(("multiple :: in address", after_colon));
            }
            compressed = true;
            after_double_colon
        } else {
            after_colon
        };
    }
    if !remaining.is_empty() {
        return Err(("trailing garbage after address", remaining));
    }
    match (groups, compressed) {
        (8, true) => Err(("the :: must expand to at least one field of zeros", "")),
        (0..=7, false) => Err(("address string too short", "")),
        _ => Ok(()),
    }
}
