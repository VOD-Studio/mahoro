//! EasyTier TOML rendering (`component/easytier/toml.go`).

const DEFAULT_LISTENER: &str = "tcp://0.0.0.0:11010";
const REQUIRED_FLAGS: [(&str, &str); 2] = [("no_tun", "true"), ("bind_device", "false")];

/// Structured EasyTier outbound options rendered to TOML.
#[derive(Debug, Default, Clone)]
pub(super) struct Config {
    pub network_name: String,
    pub network_secret: String,
    pub hostname: String,
    pub ipv4: String,
    pub dhcp: bool,
    pub peers: Vec<String>,
    pub listeners: Vec<String>,
    pub no_listener: Option<bool>,
    pub mapped_listeners: Vec<String>,
    pub exit_nodes: Vec<String>,
    pub proxy_networks: Vec<String>,
    pub instance_name: String,
    pub accept_dns: Option<bool>,
    pub enable_exit_node: Option<bool>,
    pub enable_encryption: Option<bool>,
    pub encryption_algorithm: String,
    pub private_mode: Option<bool>,
    pub latency_first: Option<bool>,
    pub disable_p2p: Option<bool>,
    pub enable_kcp_proxy: Option<bool>,
    pub disable_kcp_input: Option<bool>,
    pub enable_quic_proxy: Option<bool>,
    pub disable_quic_input: Option<bool>,
    pub mtu: i64,
    pub tld_dns_zone: String,
    pub secure_mode: Option<bool>,
    pub local_private_key: String,
    pub local_public_key: String,
}

/// One `[[peer]]` table after the public key query parameter is extracted.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Peer {
    pub uri: String,
    pub peer_public_key: String,
}

impl Config {
    fn listeners(&self) -> Vec<String> {
        match self.no_listener {
            Some(true) => Vec::new(),
            _ if !self.listeners.is_empty() => self.listeners.clone(),
            Some(false) => vec![DEFAULT_LISTENER.to_owned()],
            None => Vec::new(),
        }
    }

    /// Checks the structured fields before rendering.
    pub(super) fn validate(&self) -> Result<(), String> {
        if self.network_name.trim().is_empty() {
            return Err("easytier: network-name is required".to_owned());
        }
        if self.no_listener == Some(true) && !self.listeners.is_empty() {
            return Err("easytier: no-listener cannot be combined with listeners".to_owned());
        }
        if self.peers.is_empty() && self.listeners().is_empty() {
            return Err("easytier: peers is required when listeners are empty; implicit public.easytier.top is disabled".to_owned());
        }
        self.parsed_peers()?;
        if !self.local_public_key.is_empty() && self.local_private_key.is_empty() {
            return Err("easytier: local-public-key requires local-private-key".to_owned());
        }
        if self.secure_mode == Some(false) && self.has_secure_mode_material() {
            return Err("easytier: local keys and peer-public-key require secure-mode".to_owned());
        }
        Ok(())
    }

    fn parsed_peers(&self) -> Result<Vec<Peer>, String> {
        self.peers
            .iter()
            .enumerate()
            .map(|(index, raw)| {
                parse_peer_uri(raw).map_err(|error| format!("easytier: peers[{index}]: {error}"))
            })
            .collect()
    }

    fn has_secure_mode_material(&self) -> bool {
        if !self.local_private_key.is_empty() || !self.local_public_key.is_empty() {
            return true;
        }
        self.parsed_peers()
            .is_ok_and(|peers| peers.iter().any(|peer| !peer.peer_public_key.is_empty()))
    }

    fn secure_mode_enabled(&self) -> bool {
        self.secure_mode
            .unwrap_or_else(|| self.has_secure_mode_material())
    }

    /// Renders the EasyTier TOML for these options.
    pub(super) fn render(&self) -> Result<String, String> {
        self.validate()?;
        let mut out = String::new();
        if !self.instance_name.is_empty() {
            string_field(&mut out, "instance_name", &self.instance_name);
        }
        if !self.hostname.is_empty() {
            string_field(&mut out, "hostname", &self.hostname);
        }
        let static_ipv4 = !self.ipv4.trim().is_empty();
        if static_ipv4 {
            string_field(&mut out, "ipv4", &self.ipv4);
        }
        if self.dhcp || !static_ipv4 {
            bool_field(&mut out, "dhcp", true);
        }
        array_field(&mut out, "listeners", &self.listeners());
        if !self.mapped_listeners.is_empty() {
            array_field(&mut out, "mapped_listeners", &self.mapped_listeners);
        }
        if !self.exit_nodes.is_empty() {
            array_field(&mut out, "exit_nodes", &self.exit_nodes);
        }
        out.push_str("\n[network_identity]\n");
        string_field(&mut out, "network_name", &self.network_name);
        string_field(&mut out, "network_secret", &self.network_secret);

        let peers = self.parsed_peers()?;
        if self.secure_mode_enabled() {
            out.push_str("\n[secure_mode]\n");
            bool_field(&mut out, "enabled", true);
            if !self.local_private_key.is_empty() {
                string_field(&mut out, "local_private_key", &self.local_private_key);
            }
            if !self.local_public_key.is_empty() {
                string_field(&mut out, "local_public_key", &self.local_public_key);
            }
        }
        for peer in &peers {
            out.push_str("\n[[peer]]\n");
            string_field(&mut out, "uri", &peer.uri);
            if !peer.peer_public_key.is_empty() {
                string_field(&mut out, "peer_public_key", &peer.peer_public_key);
            }
        }
        for network in &self.proxy_networks {
            out.push_str("\n[[proxy_network]]\n");
            string_field(&mut out, "cidr", network);
        }

        out.push_str("\n[flags]\n");
        bool_field(&mut out, "no_tun", true);
        bool_field(&mut out, "bind_device", false);
        optional_bool_field(&mut out, "accept_dns", self.accept_dns);
        optional_bool_field(&mut out, "enable_exit_node", self.enable_exit_node);
        optional_bool_field(&mut out, "enable_encryption", self.enable_encryption);
        if !self.encryption_algorithm.is_empty() {
            string_field(&mut out, "encryption_algorithm", &self.encryption_algorithm);
        }
        optional_bool_field(&mut out, "private_mode", self.private_mode);
        optional_bool_field(&mut out, "latency_first", self.latency_first);
        optional_bool_field(&mut out, "disable_p2p", self.disable_p2p);
        optional_bool_field(&mut out, "enable_kcp_proxy", self.enable_kcp_proxy);
        optional_bool_field(&mut out, "disable_kcp_input", self.disable_kcp_input);
        optional_bool_field(&mut out, "enable_quic_proxy", self.enable_quic_proxy);
        optional_bool_field(&mut out, "disable_quic_input", self.disable_quic_input);
        if self.mtu > 0 {
            out.push_str(&format!("mtu = {}\n", self.mtu));
        }
        if !self.tld_dns_zone.is_empty() {
            string_field(&mut out, "tld_dns_zone", &self.tld_dns_zone);
        }
        Ok(out)
    }
}

/// Splits `peer-public-key` (or `peer_public_key`) out of a peer URI query.
pub(super) fn parse_peer_uri(raw: &str) -> Result<Peer, String> {
    let raw = raw.trim();
    if raw.is_empty() {
        return Err("uri is required".to_owned());
    }
    check_go_url(raw).map_err(|error| format!("invalid uri: parse {}: {error}", quote(raw)))?;
    let (before_fragment, fragment) = match raw.split_once('#') {
        Some((before, fragment)) => (before, Some(fragment)),
        None => (raw, None),
    };
    let Some((base, query)) = before_fragment.split_once('?') else {
        return Ok(plain_peer(raw));
    };
    if query.is_empty() {
        return Ok(plain_peer(raw));
    }
    let mut kept = Vec::new();
    let mut key = None;
    for pair in query.split('&').filter(|pair| !pair.is_empty()) {
        let (name, value) = pair.split_once('=').unwrap_or((pair, ""));
        let name = path_unescape(name).map_err(|error| format!("invalid uri query: {error}"))?;
        if matches!(name.as_str(), "peer-public-key" | "peer_public_key") {
            key = Some(
                path_unescape(value)
                    .map_err(|error| format!("invalid peer-public-key: {error}"))?,
            );
        } else {
            kept.push(pair);
        }
    }
    let Some(key) = key else {
        return Ok(plain_peer(raw));
    };
    let mut uri = base.to_owned();
    if !kept.is_empty() {
        uri.push('?');
        uri.push_str(&kept.join("&"));
    }
    if let Some(fragment) = fragment.filter(|fragment| !fragment.is_empty()) {
        uri.push('#');
        uri.push_str(fragment);
    }
    Ok(Peer {
        uri,
        peer_public_key: key,
    })
}

fn plain_peer(raw: &str) -> Peer {
    Peer {
        uri: raw.to_owned(),
        peer_public_key: String::new(),
    }
}

/// Rejects the inputs Go's `url.Parse` refuses for an absolute peer URI.
fn check_go_url(raw: &str) -> Result<(), String> {
    if raw.bytes().any(|byte| byte < 0x20 || byte == 0x7f) {
        return Err("net/url: invalid control character in URL".to_owned());
    }
    let (raw, fragment) = raw.split_once('#').unwrap_or((raw, ""));
    unescape(fragment)?;
    let rest = match scheme_end(raw)? {
        Some(end) => &raw[end + 1..],
        None => {
            let path = raw.split_once('?').map_or(raw, |(path, _)| path);
            let segment = path.split_once('/').map_or(path, |(segment, _)| segment);
            if !path.starts_with('/') && segment.contains(':') {
                return Err("first path segment in URL cannot contain colon".to_owned());
            }
            return unescape(path).map(drop);
        }
    };
    let rest = rest.split_once('?').map_or(rest, |(rest, _)| rest);
    let Some(rest) = rest.strip_prefix("//") else {
        return Ok(());
    };
    let (authority, path) = match rest.find('/') {
        Some(index) => rest.split_at(index),
        None => (rest, ""),
    };
    let host = authority
        .rsplit_once('@')
        .map_or(authority, |(_, host)| host);
    check_host(host)?;
    unescape(path).map(drop)
}

fn scheme_end(raw: &str) -> Result<Option<usize>, String> {
    for (index, byte) in raw.bytes().enumerate() {
        match byte {
            b'a'..=b'z' | b'A'..=b'Z' => {}
            b'0'..=b'9' | b'+' | b'-' | b'.' if index > 0 => {}
            b':' if index == 0 => return Err("missing protocol scheme".to_owned()),
            b':' => return Ok(Some(index)),
            _ => return Ok(None),
        }
    }
    Ok(None)
}

fn check_host(host: &str) -> Result<(), String> {
    let port = if host.starts_with('[') {
        let Some(end) = host.rfind(']') else {
            return Err("missing ']' in host".to_owned());
        };
        &host[end + 1..]
    } else {
        host.rfind(':').map_or("", |index| &host[index..])
    };
    if !port.is_empty()
        && !(port.starts_with(':') && port[1..].bytes().all(|byte| byte.is_ascii_digit()))
    {
        return Err(format!("invalid port {} after host", quote(port)));
    }
    unescape(host).map(drop)
}

/// Go's `url.PathUnescape`.
fn path_unescape(text: &str) -> Result<String, String> {
    let bytes = unescape(text)?;
    Ok(String::from_utf8_lossy(&bytes).into_owned())
}

fn unescape(text: &str) -> Result<Vec<u8>, String> {
    let bytes = text.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut index = 0;
    while index < bytes.len() {
        if bytes[index] != b'%' {
            out.push(bytes[index]);
            index += 1;
            continue;
        }
        let digits = bytes.get(index + 1..index + 3);
        let Some(value) = digits
            .and_then(|digits| std::str::from_utf8(digits).ok())
            .filter(|digits| digits.bytes().all(|byte| byte.is_ascii_hexdigit()))
            .and_then(|digits| u8::from_str_radix(digits, 16).ok())
        else {
            let end = (index + 3).min(bytes.len());
            let escape = String::from_utf8_lossy(&bytes[index..end]);
            return Err(format!("invalid URL escape {}", quote(&escape)));
        };
        out.push(value);
        index += 3;
    }
    Ok(out)
}

/// Forces `no_tun = true` and `bind_device = false` in the `[flags]` table.
pub(super) fn apply_required_flags(config: &str) -> String {
    let mut out: Vec<String> = Vec::new();
    let mut section = String::new();
    let mut seen = [false; REQUIRED_FLAGS.len()];
    let mut wrote_flags = false;
    let mut flush = |section: &str, out: &mut Vec<String>, seen: &mut [bool; 2]| {
        if section != "flags" {
            return;
        }
        for ((key, value), seen) in REQUIRED_FLAGS.iter().zip(seen.iter()) {
            if !seen {
                out.push(format!("{key} = {value}"));
            }
        }
        wrote_flags = true;
        *seen = [false; REQUIRED_FLAGS.len()];
    };
    for line in config.split('\n') {
        let trimmed = line.trim();
        if is_section(trimmed) {
            flush(&section, &mut out, &mut seen);
            section = section_name(trimmed);
            out.push(line.to_owned());
            continue;
        }
        if section == "flags" {
            let key = flag_key(trimmed);
            if let Some(index) = REQUIRED_FLAGS.iter().position(|(name, _)| *name == key) {
                let (key, value) = REQUIRED_FLAGS[index];
                out.push(format!("{key} = {value}"));
                seen[index] = true;
                continue;
            }
        }
        out.push(line.to_owned());
    }
    flush(&section, &mut out, &mut seen);
    if !wrote_flags {
        if out.last().is_some_and(|line| !line.trim().is_empty()) {
            out.push(String::new());
        }
        out.push("[flags]".to_owned());
        for (key, value) in REQUIRED_FLAGS {
            out.push(format!("{key} = {value}"));
        }
    }
    format!("{}\n", out.join("\n").trim())
}

fn is_section(trimmed: &str) -> bool {
    if !trimmed.starts_with('[') {
        return false;
    }
    let Some(end) = trimmed.find(']') else {
        return false;
    };
    let rest = trimmed[end + 1..].trim();
    rest.is_empty() || rest.starts_with('#')
}

fn section_name(trimmed: &str) -> String {
    let Some(end) = trimmed.find(']') else {
        return String::new();
    };
    let name = trimmed[..=end].trim();
    let name = name
        .strip_prefix("[[")
        .or_else(|| name.strip_prefix('['))
        .unwrap_or(name);
    let name = name
        .strip_suffix("]]")
        .or_else(|| name.strip_suffix(']'))
        .unwrap_or(name);
    name.trim_matches(['"', '\'']).to_owned()
}

fn flag_key(trimmed: &str) -> &str {
    trimmed
        .split_once('=')
        .map_or("", |(key, _)| key.trim().trim_matches(['"', '\'']))
}

/// Prepends the instance identity the way the EasyTier Go host binds it.
pub(super) fn bind_instance_identity(config: &str, id: &str, name: &str) -> String {
    let kept: Vec<&str> = config
        .split('\n')
        .filter(|line| {
            let trimmed = line.trim();
            if !trimmed.starts_with("instance_id") && !trimmed.starts_with("instance_name") {
                return true;
            }
            let key = trimmed
                .split_once('=')
                .map_or(trimmed, |(key, _)| key.trim());
            !matches!(key, "instance_id" | "instance_name")
        })
        .collect();
    let mut out = String::new();
    string_field(&mut out, "instance_id", id);
    string_field(&mut out, "instance_name", name);
    out.push('\n');
    out.push_str(kept.join("\n").trim());
    out
}

fn string_field(out: &mut String, name: &str, value: &str) {
    out.push_str(&format!("{name} = {}\n", quote(value)));
}

fn bool_field(out: &mut String, name: &str, value: bool) {
    out.push_str(&format!("{name} = {value}\n"));
}

fn optional_bool_field(out: &mut String, name: &str, value: Option<bool>) {
    if let Some(value) = value {
        bool_field(out, name, value);
    }
}

fn array_field(out: &mut String, name: &str, values: &[String]) {
    let values: Vec<String> = values.iter().map(|value| quote(value)).collect();
    out.push_str(&format!("{name} = [{}]\n", values.join(", ")));
}

/// Quotes like Go's `json.Marshal`, which TOML basic strings accept unchanged.
fn quote(value: &str) -> String {
    let mut out = String::with_capacity(value.len() + 2);
    out.push('"');
    for character in value.chars() {
        match character {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '\u{8}' => out.push_str("\\b"),
            '\u{c}' => out.push_str("\\f"),
            '<' | '>' | '&' | '\u{2028}' | '\u{2029}' => {
                out.push_str(&format!("\\u{:04x}", u32::from(character)));
            }
            character if u32::from(character) < 0x20 => {
                out.push_str(&format!("\\u{:04x}", u32::from(character)));
            }
            character => out.push(character),
        }
    }
    out.push('"');
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn peers(uris: &[&str]) -> Vec<String> {
        uris.iter().map(|uri| (*uri).to_owned()).collect()
    }

    fn example() -> Config {
        Config {
            network_name: "example".to_owned(),
            network_secret: "secret".to_owned(),
            peers: peers(&["tcp://192.0.2.10:11010"]),
            ..Config::default()
        }
    }

    #[test]
    fn missing_peers_without_listeners_fail() {
        let config = Config {
            network_name: "example".to_owned(),
            ..Config::default()
        };
        assert_eq!(
            config.render().unwrap_err(),
            "easytier: peers is required when listeners are empty; implicit public.easytier.top is disabled"
        );
    }

    #[test]
    fn no_listener_false_uses_the_default_listener() {
        let toml = Config {
            network_name: "example".to_owned(),
            no_listener: Some(false),
            ..Config::default()
        }
        .render()
        .unwrap();
        assert!(
            toml.contains(r#"listeners = ["tcp://0.0.0.0:11010"]"#),
            "{toml}"
        );
        assert!(toml.contains("no_tun = true") && toml.contains("bind_device = false"));
    }

    #[test]
    fn render_matches_the_reference_layout() {
        let toml = Config {
            hostname: "node-a".to_owned(),
            ipv4: "10.144.0.1/24".to_owned(),
            instance_name: "et".to_owned(),
            proxy_networks: peers(&["10.0.0.0/24"]),
            enable_exit_node: Some(true),
            mtu: 1300,
            ..example()
        }
        .render()
        .unwrap();
        assert_eq!(
            toml,
            "instance_name = \"et\"\nhostname = \"node-a\"\nipv4 = \"10.144.0.1/24\"\nlisteners = []\n\n[network_identity]\nnetwork_name = \"example\"\nnetwork_secret = \"secret\"\n\n[[peer]]\nuri = \"tcp://192.0.2.10:11010\"\n\n[[proxy_network]]\ncidr = \"10.0.0.0/24\"\n\n[flags]\nno_tun = true\nbind_device = false\nenable_exit_node = true\nmtu = 1300\n"
        );
    }

    #[test]
    fn multiple_peers_render_separate_tables() {
        let toml = Config {
            peers: peers(&["tcp://192.0.2.10:11010", "udp://192.0.2.11:11010"]),
            ..example()
        }
        .render()
        .unwrap();
        assert_eq!(toml.matches("[[peer]]").count(), 2);
        assert!(toml.contains(r#"uri = "udp://192.0.2.11:11010""#));
    }

    #[test]
    fn dhcp_is_the_default_without_a_static_address() {
        let toml = example().render().unwrap();
        assert!(
            toml.contains("dhcp = true") && !toml.contains("ipv4"),
            "{toml}"
        );
        let toml = Config {
            ipv4: "10.144.0.10".to_owned(),
            ..example()
        }
        .render()
        .unwrap();
        assert!(!toml.contains("dhcp = true") && toml.contains(r#"ipv4 = "10.144.0.10""#));
    }

    #[test]
    fn tld_dns_zone_is_written() {
        let toml = Config {
            tld_dns_zone: "overlay.example.".to_owned(),
            ..example()
        }
        .render()
        .unwrap();
        assert!(toml.contains(r#"tld_dns_zone = "overlay.example.""#));
    }

    #[test]
    fn secure_mode_renders_local_keys() {
        let toml = Config {
            secure_mode: Some(true),
            local_private_key: "AAAA=".to_owned(),
            local_public_key: "BBBB=".to_owned(),
            ..example()
        }
        .render()
        .unwrap();
        assert!(toml.contains("[secure_mode]\nenabled = true\nlocal_private_key = \"AAAA=\"\nlocal_public_key = \"BBBB=\"\n"));
    }

    #[test]
    fn a_pinned_peer_enables_secure_mode() {
        let toml = Config {
            peers: peers(&["tcp://relay.example.com:11010?peer-public-key=CCCC="]),
            ..example()
        }
        .render()
        .unwrap();
        assert!(toml.contains("[secure_mode]\nenabled = true\n"), "{toml}");
        assert!(
            toml.contains("uri = \"tcp://relay.example.com:11010\"\npeer_public_key = \"CCCC=\"\n")
        );
    }

    #[test]
    fn invalid_secure_mode_combinations_fail() {
        let pinned = Config {
            secure_mode: Some(false),
            peers: peers(&["tcp://relay.example.com:11010?peer-public-key=CCCC="]),
            ..example()
        };
        assert_eq!(
            pinned.validate().unwrap_err(),
            "easytier: local keys and peer-public-key require secure-mode"
        );
        let public_only = Config {
            local_public_key: "BBBB=".to_owned(),
            ..example()
        };
        assert_eq!(
            public_only.validate().unwrap_err(),
            "easytier: local-public-key requires local-private-key"
        );
        let conflict = Config {
            no_listener: Some(true),
            listeners: peers(&["tcp://0.0.0.0:11010"]),
            ..example()
        };
        assert_eq!(
            conflict.validate().unwrap_err(),
            "easytier: no-listener cannot be combined with listeners"
        );
        let empty = Config {
            peers: peers(&[""]),
            ..example()
        };
        assert_eq!(
            empty.validate().unwrap_err(),
            "easytier: peers[0]: uri is required"
        );
    }

    #[test]
    fn peer_uri_query_keeps_other_parameters() {
        let peer = parse_peer_uri(
            " tcp://relay.example.com:11010?foo=1&peer-public-key=CC%2BCC/CC=&bar=2 ",
        )
        .unwrap();
        assert_eq!(peer.uri, "tcp://relay.example.com:11010?foo=1&bar=2");
        assert_eq!(peer.peer_public_key, "CC+CC/CC=");
        let peer = parse_peer_uri("tcp://relay.example.com:11010?peer_public_key=CCCC=").unwrap();
        assert_eq!(peer.uri, "tcp://relay.example.com:11010");
        assert_eq!(peer.peer_public_key, "CCCC=");
        assert_eq!(
            parse_peer_uri("tcp://192.0.2.10:11010?foo=1").unwrap(),
            plain_peer("tcp://192.0.2.10:11010?foo=1")
        );
    }

    #[test]
    fn malformed_peer_uris_report_go_errors() {
        assert_eq!(
            parse_peer_uri("tcp://h:x").unwrap_err(),
            r#"invalid uri: parse "tcp://h:x": invalid port ":x" after host"#
        );
        assert_eq!(
            parse_peer_uri("://h").unwrap_err(),
            r#"invalid uri: parse "://h": missing protocol scheme"#
        );
        assert_eq!(
            parse_peer_uri("tcp://h:1?peer-public-key=%zz").unwrap_err(),
            r#"invalid peer-public-key: invalid URL escape "%zz""#
        );
    }

    #[test]
    fn required_flags_are_injected_or_replaced() {
        let added = apply_required_flags("[network_identity]\nnetwork_name = \"n\"\n");
        assert_eq!(
            added,
            "[network_identity]\nnetwork_name = \"n\"\n\n[flags]\nno_tun = true\nbind_device = false\n"
        );
        let replaced =
            apply_required_flags("[flags] # tun flags\n\"no_tun\" = false\nmtu = 1200\n");
        assert_eq!(
            replaced,
            "[flags] # tun flags\nno_tun = true\nmtu = 1200\n\nbind_device = false\n"
        );
    }

    #[test]
    fn identity_replaces_existing_keys() {
        let bound =
            bind_instance_identity("instance_name = \"x\"\nhostname = \"h\"\n", "id", "name");
        assert_eq!(
            bound,
            "instance_id = \"id\"\ninstance_name = \"name\"\n\nhostname = \"h\""
        );
    }
}
