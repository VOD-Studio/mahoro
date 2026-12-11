//! Named Sudoku listener configuration and server-side transport options.

use std::fmt;
use std::time::Duration;

use mahoro_common::structure::{DynValue, StructureDecoder};
use mahoro_transport::sudoku::httpmask::TunnelMode;
use mahoro_transport::sudoku::raw;

use super::named_tunnel::{collect_error, decode_flag, decode_int, decode_text, go_kind};

#[derive(Clone, PartialEq, Eq)]
pub struct NamedSudoku {
    key: String,
    aead_method: String,
    padding_min: Option<i64>,
    padding_max: Option<i64>,
    table_type: String,
    handshake_timeout: Option<i64>,
    pure_downlink: bool,
    custom_table: String,
    custom_tables: Vec<String>,
    mask_disabled: bool,
    mask_mode: String,
    path_root: String,
    pub fallback: String,
}

/// Table setup belongs to listener creation. Some protocol options are
/// validated only when a connection attempts its Sudoku handshake.
pub enum SudokuServerTransport {
    Ready(raw::Config),
    Reject(String),
}

impl fmt::Debug for NamedSudoku {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("NamedSudoku")
            .field("aead_method", &self.aead_method)
            .field("table_type", &self.table_type)
            .field("mask_disabled", &self.mask_disabled)
            .field("mask_mode", &self.mask_mode)
            .finish_non_exhaustive()
    }
}

impl NamedSudoku {
    pub(super) fn decode(fields: &StructureDecoder<'_>, errors: &mut Vec<String>) -> Self {
        let key = collect_error(errors, decode_text(fields, "key", "key"));
        let aead_method = collect_error(errors, decode_text(fields, "aead-method", "aead-method"));
        let padding_min = collect_error(errors, optional_int(fields, "padding-min"));
        let padding_max = collect_error(errors, optional_int(fields, "padding-max"));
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
        if let Some(nested) = collect_error(errors, mask_fields(fields)) {
            let disable = nested.get_bool_opt("disable").map_err(|_| {
                format!(
                    "'httpmask.disable' expected type 'bool', got unconvertible type '{}'",
                    go_kind(nested.get("disable"))
                )
            });
            mask_disabled = collect_error(errors, disable).unwrap_or_default();
            let mode = collect_error(errors, decode_text(&nested, "mode", "httpmask.mode"));
            let path = collect_error(
                errors,
                decode_text(&nested, "path-root", "httpmask.path-root"),
            );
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
            padding_min,
            padding_max,
            table_type,
            handshake_timeout,
            pure_downlink,
            custom_table,
            custom_tables,
            mask_disabled,
            mask_mode,
            path_root: path_root.trim().to_owned(),
            fallback: fallback.trim().to_owned(),
        }
    }

    pub(super) fn missing_key(&self) -> bool {
        self.key.is_empty()
    }

    pub fn uses_legacy_mask(&self) -> bool {
        !self.mask_disabled && matches!(self.mode().as_str(), "" | "legacy")
    }

    pub fn httpmask_tunnel(&self) -> Option<(TunnelMode, &str)> {
        if self.mask_disabled {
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
        let mut options = raw::Options::default();
        options.key.clone_from(&self.key);
        options.table_type.clone_from(&self.table_type);
        options.custom_table.clone_from(&self.custom_table);
        options.custom_tables.clone_from(&self.custom_tables);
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
        let min = self.padding_min.unwrap_or_else(|| {
            i64::from(options.padding_min).min(self.padding_max.unwrap_or(i64::MAX))
        });
        let max = self.padding_max.unwrap_or_else(|| {
            i64::from(options.padding_max).max(self.padding_min.unwrap_or(i64::MIN))
        });
        for (name, padding) in [("padding-min", min), ("padding-max", max)] {
            if !(0..=100).contains(&padding) {
                return Err(format!("{name} must be between 0 and 100, got {padding}"));
            }
        }
        if max < min {
            return Err(format!(
                "padding-max ({max}) must be >= padding-min ({min})"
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
        options.padding_min = min as i32;
        options.padding_max = max as i32;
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
    use super::super::{ConfigError, parse_and_validate};
    use super::SudokuServerTransport;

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
            "  key: sudoku\n  http-mask-mode: poll\n  httpmask: {disable: true}\n  padding-max: 2\n",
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
        ] {
            assert!(matches!(
                parse_and_validate(&config(options)),
                Err(ConfigError::ReferenceDiagnostic(error)) if error == expected,
            ));
        }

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
}
