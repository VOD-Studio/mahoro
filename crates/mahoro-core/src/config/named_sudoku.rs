//! Named Sudoku listener configuration and server-side transport options (v1 and v2).

use std::fmt;
use std::sync::Arc;
use std::time::Duration;

use mahoro_common::structure::fields::decode_f64;
use mahoro_common::structure::{DynValue, StructureDecoder};
use mahoro_transport::sudoku::httpmask::TunnelMode;
use mahoro_transport::sudoku::{raw, tsudoku};

use super::named_tunnel::{collect_error, decode_flag, decode_int, decode_text, go_kind};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SudokuUser {
    pub key: String,
    pub alias: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SudokuV2UdpMode {
    On,
    Off,
    Force,
}

/// Validated Sudoku v2 listener transport configuration.
pub struct SudokuV2Config {
    pub server: Arc<tsudoku::Server>,
    pub udp_mode: SudokuV2UdpMode,
    pub httpht_enabled: bool,
    pub fallback: Option<tsudoku::FallbackTarget>,
}

#[derive(Clone)]
pub struct NamedSudoku {
    key: String,
    aead_method: String,
    padding_rate: f64,
    table_type: String,
    handshake_timeout: Option<i64>,
    pure_downlink: bool,
    custom_table: String,
    custom_tables: Vec<String>,
    mask_disabled: bool,
    mask_mode: String,
    path_root: String,
    httpmask_present: bool,
    httpmask_disable: bool,
    httpmask_v1_fields: bool,
    pub fallback: String,
    users: Vec<SudokuUser>,
    udp_mode: String,
}

impl PartialEq for NamedSudoku {
    fn eq(&self, other: &Self) -> bool {
        self.key == other.key
            && self.aead_method == other.aead_method
            && canonical_f64_bits(self.padding_rate) == canonical_f64_bits(other.padding_rate)
            && self.table_type == other.table_type
            && self.handshake_timeout == other.handshake_timeout
            && self.pure_downlink == other.pure_downlink
            && self.custom_table == other.custom_table
            && self.custom_tables == other.custom_tables
            && self.mask_disabled == other.mask_disabled
            && self.mask_mode == other.mask_mode
            && self.path_root == other.path_root
            && self.httpmask_present == other.httpmask_present
            && self.httpmask_disable == other.httpmask_disable
            && self.httpmask_v1_fields == other.httpmask_v1_fields
            && self.fallback == other.fallback
            && self.users == other.users
            && self.udp_mode == other.udp_mode
    }
}

impl Eq for NamedSudoku {}

fn canonical_f64_bits(value: f64) -> u64 {
    if value == 0.0 {
        0.0f64.to_bits()
    } else if value.is_nan() {
        f64::NAN.to_bits()
    } else {
        value.to_bits()
    }
}

/// Table setup belongs to listener creation. Some v1 protocol options are
/// validated only when a connection attempts its Sudoku handshake.
pub enum SudokuServerTransport {
    Ready(raw::Config),
    Reject(String),
    V2(SudokuV2Config),
}

impl fmt::Debug for NamedSudoku {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("NamedSudoku")
            .field("version", if self.is_v2() { &2 } else { &1 })
            .field("aead_method", &self.aead_method)
            .field("padding_rate", &self.padding_rate)
            .field("table_type", &self.table_type)
            .field("mask_disabled", &self.mask_disabled)
            .field("mask_mode", &self.mask_mode)
            .field("udp_mode", &self.udp_mode)
            .field("users", &self.users.len())
            .finish_non_exhaustive()
    }
}

impl NamedSudoku {
    pub(super) fn decode(fields: &StructureDecoder<'_>, errors: &mut Vec<String>) -> Self {
        let key = collect_error(errors, decode_text(fields, "key", "key"));
        let aead_method = collect_error(errors, decode_text(fields, "aead-method", "aead-method"));
        let padding_rate = collect_error(errors, decode_f64(fields, "padding-rate"));
        let table_type = collect_error(errors, decode_text(fields, "table-type", "table-type"));
        let handshake_timeout = collect_error(errors, optional_int(fields, "handshake-timeout"));
        let pure_downlink =
            collect_error(errors, decode_flag(fields, "enable-pure-downlink", true));
        let custom_table =
            collect_error(errors, decode_text(fields, "custom-table", "custom-table"));
        let custom_tables = collect_error(errors, custom_tables(fields));
        let mut mask_disabled =
            collect_error(errors, decode_flag(fields, "disable-http-mask", false));
        let mut mask_mode = collect_error(
            errors,
            decode_text(fields, "http-mask-mode", "http-mask-mode"),
        );
        let mut path_root = collect_error(errors, decode_text(fields, "path-root", "path-root"));
        let fallback = collect_error(errors, decode_text(fields, "fallback", "fallback"));
        let users = collect_error(errors, decode_users(fields));
        let udp_mode = collect_error(errors, decode_text(fields, "udp-mode", "udp-mode"));
        let mut httpmask_present = false;
        let mut httpmask_disable = false;
        let mut httpmask_v1_fields = false;
        if let Some(nested) = collect_error(errors, mask_fields(fields)) {
            httpmask_present = true;
            let disable = nested.get_bool_opt("disable").map_err(|_| {
                format!(
                    "'httpmask.disable' expected type 'bool', got unconvertible type '{}'",
                    go_kind(nested.get("disable"))
                )
            });
            httpmask_disable = collect_error(errors, disable).unwrap_or_default();
            mask_disabled = httpmask_disable;
            let mode = collect_error(errors, decode_text(&nested, "mode", "httpmask.mode"));
            let path = collect_error(
                errors,
                decode_text(&nested, "path-root", "httpmask.path-root"),
            );
            if !mode.is_empty() || !path.is_empty() {
                httpmask_v1_fields = true;
            }
            if !mode.is_empty() {
                mask_mode = mode;
            }
            if !path.trim().is_empty() {
                path_root = path;
            }
        }
        Self {
            key,
            aead_method,
            padding_rate,
            table_type,
            handshake_timeout,
            pure_downlink,
            custom_table,
            custom_tables,
            mask_disabled,
            mask_mode,
            path_root: path_root.trim().to_owned(),
            httpmask_present,
            httpmask_disable,
            httpmask_v1_fields,
            fallback: fallback.trim().to_owned(),
            users,
            udp_mode,
        }
    }

    pub(super) fn validate(&self) -> Result<(), &'static str> {
        if self.key.is_empty() {
            return Err("sudoku inbound requires key");
        }
        if self.is_v2() {
            if self.httpmask_present && self.httpmask_v1_fields {
                return Err("sudoku inbound httpmask: mode and path-root are for version 1");
            }
        } else if !self.udp_mode.is_empty() {
            return Err("udp-mode is for sudoku v2, which takes users");
        }
        Ok(())
    }

    pub fn is_v2(&self) -> bool {
        !self.users.is_empty()
    }

    /// Returns `(listen_tcp, listen_udp)` for this Sudoku listener.
    pub fn transports(&self) -> (bool, bool) {
        if !self.is_v2() {
            return (true, false);
        }
        match self.udp_mode.as_str() {
            "off" => (true, false),
            "force" => (false, true),
            _ => (true, true),
        }
    }

    pub fn uses_legacy_mask(&self) -> bool {
        !self.is_v2() && !self.mask_disabled && matches!(self.mode().as_str(), "" | "legacy")
    }

    pub fn httpmask_tunnel(&self) -> Option<(TunnelMode, &str)> {
        if self.is_v2() || self.mask_disabled {
            return None;
        }
        let mode = match self.mode().as_str() {
            "ws" => TunnelMode::WebSocket,
            "stream" => TunnelMode::Stream,
            "poll" => TunnelMode::Poll,
            "auto" => TunnelMode::Auto,
            _ => return None,
        };
        Some((mode, &self.path_root))
    }

    fn mode(&self) -> String {
        self.mask_mode.trim().to_ascii_lowercase()
    }

    pub fn server_transport(&self) -> Result<SudokuServerTransport, String> {
        if self.is_v2() {
            return self.v2_transport().map(SudokuServerTransport::V2);
        }
        if !(0.0..=1.0).contains(&self.padding_rate) {
            return Err(format!(
                "padding-rate {} is outside [0, 1]",
                self.padding_rate
            ));
        }
        let mut options = raw::Options::default();
        options.key.clone_from(&self.key);
        options.table_type.clone_from(&self.table_type);
        options.custom_table.clone_from(&self.custom_table);
        options.custom_tables.clone_from(&self.custom_tables);
        options.padding_rate = self.padding_rate;
        options.pure_downlink = self.pure_downlink;
        // When these options fail, Config::new still validates table setup with
        // the default handshake values, as the reference does before accepting.
        let handshake = self.apply_handshake_settings(&mut options);
        let transport =
            raw::Config::new(options, raw::Role::Server).map_err(|error| error.to_string())?;
        Ok(match handshake {
            Ok(()) => SudokuServerTransport::Ready(transport),
            Err(error) => SudokuServerTransport::Reject(error),
        })
    }

    fn v2_transport(&self) -> Result<SudokuV2Config, String> {
        if !(0.0..=1.0).contains(&self.padding_rate) {
            return Err("sudoku: padding-rate is outside [0, 1]".to_owned());
        }
        let udp_mode = match self.udp_mode.as_str() {
            "" | "on" => SudokuV2UdpMode::On,
            "off" => SudokuV2UdpMode::Off,
            "force" => SudokuV2UdpMode::Force,
            _ => return Err(r#"sudoku: udp-mode: "on", "off" or "force""#.to_owned()),
        };
        let httpht_enabled = self.httpmask_present && !self.httpmask_disable;
        if udp_mode == SudokuV2UdpMode::Force && httpht_enabled {
            return Err(
                "sudoku: httpmask comes over tcp, which a server with udp-mode force does not serve"
                    .to_owned(),
            );
        }
        let fallback = if udp_mode == SudokuV2UdpMode::Force || self.fallback.is_empty() {
            None
        } else {
            Some(tsudoku::parse_fallback(&self.fallback)?)
        };
        let users: Vec<tsudoku::User> = self
            .users
            .iter()
            .map(|u| tsudoku::User {
                credential: u.key.clone(),
                name: u.alias.clone(),
            })
            .collect();
        let server = tsudoku::Server::new(&self.key, &users, self.padding_rate)
            .map_err(|error| error.to_string())?;
        Ok(SudokuV2Config {
            server: Arc::new(server),
            udp_mode,
            httpht_enabled,
            fallback,
        })
    }

    fn apply_handshake_settings(&self, options: &mut raw::Options) -> Result<(), String> {
        if !matches!(
            self.aead_method.as_str(),
            "" | "aes-128-gcm" | "chacha20-poly1305" | "none"
        ) {
            return Err(format!(
                "invalid aead-method: {}, must be one of: aes-128-gcm, chacha20-poly1305, none",
                self.aead_method
            ));
        }
        let timeout = if let Some(seconds) = self.handshake_timeout {
            if seconds < 0 {
                return Err(format!("handshake-timeout must be >= 0, got {seconds}"));
            }
            // The reference's time.Duration uses signed nanoseconds and defaults when the duration is zero.
            let nanos = seconds.wrapping_mul(1_000_000_000);
            Duration::from_nanos(u64::try_from(nanos).unwrap_or_default())
        } else {
            options.handshake_timeout
        };
        if !matches!(
            self.mode().as_str(),
            "" | "legacy" | "stream" | "poll" | "auto" | "ws"
        ) {
            return Err(format!(
                "invalid http-mask-mode: {}, must be one of: legacy, stream, poll, auto, ws",
                self.mask_mode
            ));
        }
        raw::validate_legacy_path_root(&self.path_root).map_err(|error| error.to_string())?;
        if !self.aead_method.is_empty() {
            options.method.clone_from(&self.aead_method);
        }
        options.handshake_timeout = timeout;
        Ok(())
    }
}

fn optional_int(fields: &StructureDecoder<'_>, key: &str) -> Result<Option<i64>, String> {
    match fields.get(key) {
        None | Some(DynValue::Null) => Ok(None),
        Some(_) => decode_int(fields, key).map(Some),
    }
}

fn custom_tables(fields: &StructureDecoder<'_>) -> Result<Vec<String>, String> {
    let items = match fields.get("custom-tables") {
        None | Some(DynValue::Null) => return Ok(Vec::new()),
        Some(DynValue::Seq(items)) => items,
        Some(_) => return Err("'custom-tables' is not a slice".to_owned()),
    };
    if let Some((index, value)) = items.iter().enumerate().find(|(_, item)| {
        matches!(
            item,
            DynValue::Bool(_) | DynValue::Map(_) | DynValue::Seq(_)
        )
    }) {
        return Err(format!(
            "'custom-tables[{index}]' expected type 'string', got unconvertible type '{}'",
            go_kind(Some(value))
        ));
    }
    fields
        .get_string_slice_opt("custom-tables")
        .map(Option::unwrap_or_default)
        .map_err(|error| error.to_string())
}

fn decode_users(fields: &StructureDecoder<'_>) -> Result<Vec<SudokuUser>, String> {
    let items = match fields.get("users") {
        None | Some(DynValue::Null) => return Ok(Vec::new()),
        Some(DynValue::Seq(items)) => items,
        Some(_) => return Err("'users' is not a slice".to_owned()),
    };
    let mut users = Vec::with_capacity(items.len());
    for (index, item) in items.iter().enumerate() {
        let map = match item {
            DynValue::Map(map) => map,
            DynValue::Null => {
                users.push(SudokuUser {
                    key: String::new(),
                    alias: String::new(),
                });
                continue;
            }
            other => {
                return Err(format!(
                    "'users[{index}]' expected a map, got '{}'",
                    go_kind(Some(other))
                ));
            }
        };
        let entry = StructureDecoder::new_proxy_or_inbound(map);
        if entry.get("key").is_none() {
            return Err(format!("'users[{index}]' has unset fields: key"));
        }
        let key = decode_text(&entry, "key", &format!("users[{index}].key"))?;
        let alias = decode_text(&entry, "alias", &format!("users[{index}].alias"))?;
        users.push(SudokuUser { key, alias });
    }
    Ok(users)
}

fn mask_fields<'a>(
    fields: &'a StructureDecoder<'_>,
) -> Result<Option<StructureDecoder<'a>>, String> {
    match fields.get("httpmask") {
        None | Some(DynValue::Null) => Ok(None),
        Some(DynValue::Map(map)) => Ok(Some(StructureDecoder::new_proxy_or_inbound(map))),
        Some(DynValue::Seq(_)) => Err("'httpmask' expected a map, got 'slice'".to_owned()),
        value => Err(format!(
            "'httpmask' expected a map, got '{}'",
            go_kind(value)
        )),
    }
}

#[cfg(test)]
mod tests {
    use mahoro_transport::sudoku::tsudoku::session;

    use super::super::{ConfigError, parse_and_validate};
    use super::{SudokuServerTransport, SudokuV2UdpMode};

    fn config(options: &str) -> Vec<u8> {
        format!("listeners:\n- type: sudoku\n  name: incoming\n{options}").into_bytes()
    }

    #[test]
    fn nested_httpmask_overrides_legacy_flags_and_preserves_raw_availability() {
        let legacy = parse_and_validate(&config(
            "  key: sudoku\n  disable-http-mask: true\n  http-mask-mode: ws\n  httpmask: {mode: legacy, path-root: '/root/'}\n",
        ))
        .unwrap();
        let legacy = legacy.named_proxy[0].sudoku.as_ref().unwrap();
        assert!(legacy.uses_legacy_mask());
        assert!(matches!(
            legacy.server_transport(),
            Ok(SudokuServerTransport::Ready(_))
        ));

        let raw = parse_and_validate(&config(
            "  key: sudoku\n  http-mask-mode: poll\n  httpmask: {disable: true}\n  padding-rate: 0.2\n",
        ))
        .unwrap();
        let raw = raw.named_proxy[0].sudoku.as_ref().unwrap();
        assert!(raw.httpmask_tunnel().is_none());
        assert!(!raw.uses_legacy_mask());
        assert!(matches!(
            raw.server_transport(),
            Ok(SudokuServerTransport::Ready(_))
        ));
    }

    #[test]
    fn structural_errors_and_runtime_transport_errors_remain_distinct() {
        for (options, expected) in [
            ("", "listener 0: '' has unset fields: key"),
            ("  key: null\n", "listener 0: sudoku inbound requires key"),
            (
                "  key: sudoku\n  custom-tables: t123\n",
                "listener 0: 'custom-tables' is not a slice",
            ),
            (
                "  key: sudoku\n  httpmask: {path-root: []}\n",
                "listener 0: 'httpmask.path-root' expected type 'string', got unconvertible type '[]interface {}'",
            ),
            (
                "  key: sudoku\n  udp-mode: force\n",
                "listener 0: udp-mode is for sudoku v2, which takes users",
            ),
        ] {
            assert!(matches!(
                parse_and_validate(&config(options)),
                Err(ConfigError::ReferenceDiagnostic(error)) if error == expected,
            ));
        }

        let bad_padding =
            parse_and_validate(&config("  key: sudoku\n  padding-rate: 1.5\n")).unwrap();
        assert_eq!(
            bad_padding.named_proxy[0]
                .sudoku
                .as_ref()
                .unwrap()
                .server_transport()
                .err()
                .as_deref(),
            Some("padding-rate 1.5 is outside [0, 1]")
        );

        let invalid =
            parse_and_validate(&config("  key: sudoku\n  handshake-timeout: -1\n")).unwrap();
        let invalid = invalid.named_proxy[0].sudoku.as_ref().unwrap();
        assert!(matches!(
            invalid.server_transport(),
            Ok(SudokuServerTransport::Reject(error)) if error == "handshake-timeout must be >= 0, got -1",
        ));
        let invalid_table =
            parse_and_validate(&config("  key: sudoku\n  table-type: unsupported\n")).unwrap();
        assert!(
            invalid_table.named_proxy[0]
                .sudoku
                .as_ref()
                .unwrap()
                .server_transport()
                .is_err()
        );
    }

    #[test]
    fn sudoku_v2_config_validates_users_udp_mode_and_httpmask() {
        let (srv_priv, _) = session::generate_key().unwrap();
        let (usr_priv, _) = session::generate_key().unwrap();
        let cred = session::credential(&usr_priv).unwrap();

        let basic = parse_and_validate(&config(&format!(
            "  key: \"{srv_priv}\"\n  users: [{{key: \"{cred}\", alias: alice}}]\n  padding-rate: 0.25\n"
        )))
        .unwrap();
        let s = basic.named_proxy[0].sudoku.as_ref().unwrap();
        assert!(s.is_v2());
        assert_eq!(s.transports(), (true, true));
        match s.server_transport().unwrap() {
            SudokuServerTransport::V2(v2) => {
                assert_eq!(v2.udp_mode, SudokuV2UdpMode::On);
                assert!(!v2.httpht_enabled);
            }
            _ => panic!("expected v2 transport"),
        }

        let httpht = parse_and_validate(&config(&format!(
            "  key: \"{srv_priv}\"\n  users: [{{key: \"{cred}\"}}]\n  httpmask: {{}}\n  udp-mode: off\n"
        )))
        .unwrap();
        let s = httpht.named_proxy[0].sudoku.as_ref().unwrap();
        assert_eq!(s.transports(), (true, false));
        match s.server_transport().unwrap() {
            SudokuServerTransport::V2(v2) => {
                assert_eq!(v2.udp_mode, SudokuV2UdpMode::Off);
                assert!(v2.httpht_enabled);
            }
            _ => panic!("expected v2 transport"),
        }

        let force = parse_and_validate(&config(&format!(
            "  key: \"{srv_priv}\"\n  users: [{{key: \"{cred}\"}}]\n  udp-mode: force\n"
        )))
        .unwrap();
        assert_eq!(
            force.named_proxy[0].sudoku.as_ref().unwrap().transports(),
            (false, true)
        );

        let bad_v1_mask = parse_and_validate(&config(&format!(
            "  key: \"{srv_priv}\"\n  users: [{{key: \"{cred}\"}}]\n  httpmask: {{mode: ws}}\n"
        )));
        assert!(matches!(
            bad_v1_mask,
            Err(ConfigError::ReferenceDiagnostic(error))
                if error == "listener 0: sudoku inbound httpmask: mode and path-root are for version 1"
        ));

        let force_with_mask = parse_and_validate(&config(&format!(
            "  key: \"{srv_priv}\"\n  users: [{{key: \"{cred}\"}}]\n  udp-mode: force\n  httpmask: {{}}\n"
        )))
        .unwrap();
        assert!(
            force_with_mask.named_proxy[0]
                .sudoku
                .as_ref()
                .unwrap()
                .server_transport()
                .is_err()
        );
    }
}
