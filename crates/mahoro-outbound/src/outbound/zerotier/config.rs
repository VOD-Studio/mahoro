//! ZeroTier profile decoding. Filesystem state is opened only on the first dial.

use std::collections::HashSet;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use mahoro_common::safe_path::SafePath;
use mahoro_common::structure::fields::{
    collect_error, decode_flag, decode_int, decode_string_list, decode_text, go_kind, unsigned,
};
use mahoro_common::structure::{DynValue, StructureDecoder};
use mahoro_dns::resolver::NameServer;
use mahoro_tun::ip_stack::TcpCongestion;
use mahoro_zerotier::{
    Identity,
    iplink::{MAX_MTU, MIN_MTU},
    packet::{MAX_PHYSICAL_MTU, MIN_PHYSICAL_MTU},
    parse_address, parse_network_id, trace,
    world::{World, parse_orbit},
};
use mahoro_zerotier_transport::{Config as TransportConfig, NetDialer, TcpFallbackMode};
use sha2::{Digest, Sha256};

use crate::adapter::DirectIpPreference;

pub(super) struct Profile {
    pub name: String,
    pub network: String,
    pub network_id: u64,
    pub identity: Option<Identity>,
    pub state_dir: PathBuf,
    pub planet: Option<World>,
    pub orbits: Vec<(u64, u64)>,
    pub mtu: u32,
    pub physical_mtu: usize,
    pub congestion: Option<TcpCongestion>,
    pub low_bandwidth: bool,
    pub encrypted_hello: bool,
    pub remote_trace_target: u64,
    pub remote_trace_level: u64,
    pub udp: bool,
    pub remote_dns: bool,
    pub nameservers: Vec<NameServer>,
    pub preference: DirectIpPreference,
    pub routing_mark: Option<u32>,
    pub transport: TransportConfig,
}

fn orbit_fields(value: Option<&DynValue>) -> Result<Vec<(String, String)>, String> {
    let entries = match value {
        None | Some(DynValue::Null) => return Ok(Vec::new()),
        Some(DynValue::Seq(entries)) => entries,
        _ => return Err("'orbit' is not a slice".into()),
    };
    entries
        .iter()
        .enumerate()
        .map(|(index, entry)| {
            let path = format!("orbit[{index}]");
            let fields = match entry {
                DynValue::Null => return Ok((String::new(), String::new())),
                DynValue::Map(map) => StructureDecoder::new_proxy_or_inbound(map),
                _ => {
                    return Err(format!(
                        "'{path}' expected a map, got '{}'",
                        go_kind(Some(entry))
                    ));
                }
            };
            let mut errors = Vec::new();
            let world = collect_error(
                &mut errors,
                decode_text(&fields, "world", &format!("{path}.world")),
            );
            let seed = collect_error(
                &mut errors,
                decode_text(&fields, "seed", &format!("{path}.seed")),
            );
            let missing: Vec<_> = ["seed", "world"]
                .into_iter()
                .filter(|key| fields.get(key).is_none())
                .collect();
            if !missing.is_empty() {
                errors.push(format!("'{path}' has unset fields: {}", missing.join(", ")));
            }
            if errors.is_empty() {
                Ok((world, seed))
            } else {
                Err(errors.join(","))
            }
        })
        .collect()
}

/// Errors from the option decoder precede semantic validation and the shared BasicOption fields.
pub(in crate::outbound) fn field_errors(fields: &StructureDecoder<'_>, errors: &mut Vec<String>) {
    for key in ["state-dir", "identity-secret", "planet"] {
        collect_error(errors, decode_text(fields, key, key));
    }
    collect_error(errors, decode_int(fields, "mtu"));
    match fields.get("ip-stack") {
        None | Some(DynValue::Null) => {}
        Some(DynValue::Map(stack)) => {
            let decoder = StructureDecoder::new_proxy_or_inbound(stack);
            for key in ["mode", "congestion-controller"] {
                collect_error(
                    errors,
                    decode_text(&decoder, key, &format!("ip-stack.{key}")),
                );
            }
        }
        value => errors.push(format!(
            "'ip-stack' expected a map, got '{}'",
            go_kind(value)
        )),
    }
    collect_error(errors, decode_int(fields, "physical-mtu"));
    for key in ["udp", "remote-dns-resolve"] {
        collect_error(errors, decode_flag(fields, key, false));
    }
    collect_error(errors, decode_string_list(fields, "dns"));
    for key in ["low-bandwidth", "encrypted-hello"] {
        collect_error(errors, decode_flag(fields, key, false));
    }
    for key in ["primary-port", "secondary-port"] {
        collect_error(errors, decode_int(fields, key));
    }
    for key in ["tcp-fallback-mode", "tcp-fallback-relay"] {
        collect_error(errors, decode_text(fields, key, key));
    }
    collect_error(errors, orbit_fields(fields.get("orbit")));
    collect_error(
        errors,
        decode_text(fields, "remote-trace-target", "remote-trace-target"),
    );
    collect_error(
        errors,
        unsigned(fields.get("remote-trace-level"), "remote-trace-level", 64),
    );
}

fn read_planet(home: &Path, file: &str) -> Result<World, String> {
    let path = SafePath::new(home, Path::new(file))?;
    let data = std::fs::read(path.path()).map_err(|error| {
        let (operation, reason) = match error.kind() {
            io::ErrorKind::NotFound => ("open", "no such file or directory".to_owned()),
            io::ErrorKind::PermissionDenied => ("open", "permission denied".to_owned()),
            io::ErrorKind::IsADirectory => ("read", "is a directory".to_owned()),
            io::ErrorKind::NotADirectory => ("open", "not a directory".to_owned()),
            _ => ("open", error.to_string()),
        };
        format!(
            "read ZeroTier planet: {operation} {}: {reason}",
            path.path().display()
        )
    })?;
    World::planet(&data).map_err(|error| format!("parse ZeroTier planet: {error}"))
}

impl Profile {
    pub(super) fn parse(
        name: &str,
        fields: &StructureDecoder<'_>,
        home: Option<&Path>,
    ) -> Result<Self, String> {
        let text = |key| decode_text(fields, key, key);
        let network = text("network")?;
        let network_id = parse_network_id(&network)?;
        let secret = text("identity-secret")?;
        let identity = if secret.is_empty() {
            None
        } else {
            let id = Identity::parse(&secret)
                .map_err(|e| format!("parse ZeroTier identity-secret: {e}"))?;
            if !id.has_private() {
                return Err("ZeroTier identity-secret must contain private keys: ZeroTier identity has no private key".into());
            }
            id.validate()
                .map_err(|e| format!("validate ZeroTier identity-secret: {e}"))?;
            Some(id)
        };
        let mtu = decode_int(fields, "mtu")?;
        if mtu != 0 && !(i64::from(MIN_MTU)..=i64::from(MAX_MTU)).contains(&mtu) {
            return Err(format!(
                "ZeroTier MTU must be between {MIN_MTU} and {MAX_MTU}"
            ));
        }
        let physical_mtu = decode_int(fields, "physical-mtu")?;
        if physical_mtu != 0
            && !(MIN_PHYSICAL_MTU as i64..=MAX_PHYSICAL_MTU as i64).contains(&physical_mtu)
        {
            return Err(format!(
                "ZeroTier physical MTU must be between {MIN_PHYSICAL_MTU} and {MAX_PHYSICAL_MTU}"
            ));
        }
        let file = text("planet")?;
        let planet = home
            .filter(|_| !file.is_empty())
            .map(|home| read_planet(home, &file))
            .transpose()?;
        let mut orbits = Vec::new();
        let mut seen = HashSet::new();
        for (world, seed) in orbit_fields(fields.get("orbit"))? {
            let pair = parse_orbit(&world, &seed)?;
            if !seen.insert(pair.0) {
                return Err(format!("duplicate ZeroTier orbit world {:016x}", pair.0));
            }
            orbits.push(pair);
        }
        let tcp_fallback_mode = text("tcp-fallback-mode")?
            .parse::<TcpFallbackMode>()
            .map_err(|e| e.to_string())?;
        let congestion = super::super::ip_stack_config::tcp_congestion(fields)?;
        let trace_target = text("remote-trace-target")?;
        let remote_trace_target = if trace_target.is_empty() {
            0
        } else {
            parse_address(&trace_target)
                .map_err(|_| "ZeroTier remote trace target must be a 10-digit node ID")?
        };
        let remote_trace_level =
            unsigned(fields.get("remote-trace-level"), "remote-trace-level", 64)?;
        if remote_trace_level > trace::INSANE {
            return Err(format!(
                "ZeroTier remote trace level must be between {} and {}",
                trace::NORMAL,
                trace::INSANE
            ));
        }
        let remote_dns = decode_flag(fields, "remote-dns-resolve", false)?;
        let nameservers = if remote_dns {
            let dns = decode_string_list(fields, "dns")?.unwrap_or_default();
            NameServer::parse_list(dns.iter().map(String::as_str), false)?
        } else {
            Vec::new()
        };
        let mut state_dir = PathBuf::from(text("state-dir")?);
        if state_dir.as_os_str().is_empty() {
            let instance = hex::encode(&Sha256::digest(name.as_bytes())[..6]);
            state_dir = Path::new("zerotier").join(format!("{network}-{instance}"));
        }
        if let Some(home) = home {
            state_dir = SafePath::new(home, &state_dir)?.path().to_owned();
        }
        let mark = decode_int(fields, "routing-mark")? as u32;
        let transport = TransportConfig {
            // The runtime supplies the pooled Mahoro dialer when a context is available.
            dialer: Some(Arc::new(NetDialer)),
            interface_name: text("interface-name")?,
            shared_udp: text("dialer-proxy")?.is_empty(),
            primary_port: decode_int(fields, "primary-port")?,
            secondary_port: decode_int(fields, "secondary-port")?,
            tcp_fallback_mode,
            tcp_fallback_relay: text("tcp-fallback-relay")?,
            ..Default::default()
        };
        transport.validate().map_err(|error| error.to_string())?;
        Ok(Self {
            name: name.to_owned(),
            network,
            network_id,
            identity,
            state_dir,
            planet,
            orbits,
            mtu: mtu as u32,
            physical_mtu: physical_mtu as usize,
            congestion,
            low_bandwidth: decode_flag(fields, "low-bandwidth", false)?,
            encrypted_hello: decode_flag(fields, "encrypted-hello", false)?,
            remote_trace_target,
            remote_trace_level,
            udp: decode_flag(fields, "udp", false)?,
            remote_dns,
            nameservers,
            preference: DirectIpPreference::from_config(&text("ip-version")?),
            routing_mark: (mark != 0).then_some(mark),
            transport,
        })
    }
}
