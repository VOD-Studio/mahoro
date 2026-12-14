use std::borrow::Cow;
use std::collections::BTreeMap;
use std::ffi::{OsStr, OsString};
use std::num::IntErrorKind;

use mahoro_core::config::{RawConfig, quote_diagnostic};

const ROUTING_MARK: &str = "ext-ctl-routing-mark";

struct Flag {
    name: &'static str,
    env: &'static str,
    description: &'static str,
}

const VALUE_FLAGS: &[Flag] = &[
    Flag {
        name: "d",
        env: "CLASH_HOME_DIR",
        description: "set configuration directory",
    },
    Flag {
        name: "f",
        env: "CLASH_CONFIG_FILE",
        description: "specify configuration file",
    },
    Flag {
        name: "config",
        env: "CLASH_CONFIG_STRING",
        description: "specify base64-encoded configuration string",
    },
    Flag {
        name: "age-secret-key",
        env: "CLASH_AGE_SECRET_KEY",
        description: "specify age secret key to decrypt configuration",
    },
    Flag {
        name: "ext-ui",
        env: "CLASH_OVERRIDE_EXTERNAL_UI_DIR",
        description: "override external ui directory",
    },
    Flag {
        name: "ext-ctl",
        env: "CLASH_OVERRIDE_EXTERNAL_CONTROLLER",
        description: "override external controller address",
    },
    Flag {
        name: "ext-ctl-tls",
        env: "CLASH_OVERRIDE_EXTERNAL_CONTROLLER_TLS",
        description: "override external controller tls address",
    },
    Flag {
        name: "ext-ctl-unix",
        env: "CLASH_OVERRIDE_EXTERNAL_CONTROLLER_UNIX",
        description: "override external controller unix address",
    },
    Flag {
        name: "ext-ctl-pipe",
        env: "CLASH_OVERRIDE_EXTERNAL_CONTROLLER_PIPE",
        description: "override external controller pipe address",
    },
    Flag {
        name: ROUTING_MARK,
        env: "CLASH_OVERRIDE_EXTERNAL_CONTROLLER_ROUTING_MARK",
        description: "override external controller routing mark",
    },
    Flag {
        name: "secret",
        env: "CLASH_OVERRIDE_SECRET",
        description: "override secret for RESTful API",
    },
    Flag {
        name: "post-up",
        env: "CLASH_POST_UP",
        description: "set post-up script",
    },
    Flag {
        name: "post-down",
        env: "CLASH_POST_DOWN",
        description: "set post-down script",
    },
];

const BOOL_FLAGS: &[(&str, &str)] = &[
    ("m", "set geodata mode"),
    ("t", "test configuration and exit"),
    ("v", "show current version of mihomo"),
];

pub enum FlagError {
    Help,
    Invalid(String),
}

impl FlagError {
    pub fn report(self) -> u8 {
        let code = match self {
            Self::Help => 0,
            Self::Invalid(message) => {
                eprintln!("{message}");
                2
            }
        };
        usage();
        code
    }
}

#[derive(Default)]
pub struct Flags {
    values: BTreeMap<&'static str, OsString>,
    switches: BTreeMap<&'static str, bool>,
}

impl Flags {
    pub fn parse(args: &[impl AsRef<OsStr>]) -> Result<Self, FlagError> {
        let mut values = defaults();
        let mut switches = BTreeMap::new();
        let mut args = args.iter().map(AsRef::as_ref);
        while let Some(arg) = args.next() {
            let bytes = arg.as_encoded_bytes();
            if bytes == b"-" || bytes == b"--" || !bytes.starts_with(b"-") {
                break;
            }
            let input = &bytes[if bytes.starts_with(b"--") { 2 } else { 1 }..];
            let (key, inline) = input
                .iter()
                .position(|byte| *byte == b'=')
                .map_or((input, None), |index| {
                    (&input[..index], Some(inline_value(&input[index + 1..])))
                });
            let key = String::from_utf8_lossy(key);
            if key.is_empty() || key.starts_with('-') {
                return Err(FlagError::Invalid(format!(
                    "bad flag syntax: {}",
                    arg.to_string_lossy()
                )));
            }
            if matches!(key.as_ref(), "h" | "help") {
                return Err(FlagError::Help);
            }
            if let Some(name) = BOOL_FLAGS
                .iter()
                .map(|(name, _)| *name)
                .chain(["compat-version"])
                .find(|name| *name == key)
            {
                let value = inline.as_deref().map(OsStr::to_string_lossy);
                let enabled = match value.as_deref() {
                    None | Some("1" | "t" | "T" | "true" | "TRUE" | "True") => true,
                    Some("0" | "f" | "F" | "false" | "FALSE" | "False") => false,
                    Some(value) => {
                        return Err(FlagError::Invalid(format!(
                            "invalid boolean value {} for -{name}: parse error",
                            quote_diagnostic(value)
                        )));
                    }
                };
                switches.insert(name, enabled);
            } else if let Some(flag) = VALUE_FLAGS.iter().find(|flag| flag.name == key) {
                let value = inline
                    .as_deref()
                    .or_else(|| args.next())
                    .ok_or_else(|| FlagError::Invalid(format!("flag needs an argument: -{key}")))?;
                let value = if key == ROUTING_MARK {
                    let value = value.to_string_lossy();
                    parse_mark(&value)
                        .map_err(|reason| {
                            FlagError::Invalid(format!(
                                "invalid value {} for flag -{key}: {reason}",
                                quote_diagnostic(&value)
                            ))
                        })?
                        .to_string()
                        .into()
                } else {
                    value.to_owned()
                };
                values.insert(flag.name, value);
            } else {
                return Err(FlagError::Invalid(format!(
                    "flag provided but not defined: -{key}"
                )));
            }
        }
        Ok(Self { switches, values })
    }

    pub fn value(&self, key: &str) -> &str {
        self.value_os(key).to_str().unwrap_or_default()
    }

    pub fn value_os(&self, key: &str) -> &OsStr {
        self.values
            .get(key)
            .map_or(OsStr::new(""), OsString::as_os_str)
    }

    pub fn enabled(&self, key: &str) -> bool {
        self.switches.get(key).copied().unwrap_or(false)
    }

    pub fn overrides(&self, raw: &mut RawConfig) {
        for (key, target) in [
            ("ext-ui", &mut raw.external_ui),
            ("ext-ctl", &mut raw.external_controller),
            ("ext-ctl-tls", &mut raw.external_controller_tls),
            ("ext-ctl-unix", &mut raw.external_controller_unix),
            ("ext-ctl-pipe", &mut raw.external_controller_pipe),
            ("secret", &mut raw.secret),
        ] {
            if !self.value(key).is_empty() {
                *target = self.value(key).to_owned();
            }
        }
        if let Ok(mark) = self.value(ROUTING_MARK).parse::<isize>()
            && mark != 0
        {
            raw.external_controller_routing_mark = mark as i32;
        }
        if self.enabled("m") {
            raw.geodata_mode = true;
        }
    }
}

#[cfg(unix)]
fn inline_value(bytes: &[u8]) -> Cow<'_, OsStr> {
    use std::os::unix::ffi::OsStrExt;

    Cow::Borrowed(OsStr::from_bytes(bytes))
}

#[cfg(not(unix))]
fn inline_value(bytes: &[u8]) -> Cow<'_, OsStr> {
    match String::from_utf8_lossy(bytes) {
        Cow::Borrowed(value) => Cow::Borrowed(OsStr::new(value)),
        Cow::Owned(value) => Cow::Owned(value.into()),
    }
}

fn defaults() -> BTreeMap<&'static str, OsString> {
    VALUE_FLAGS
        .iter()
        .map(|flag| {
            let value = std::env::var_os(flag.env).unwrap_or_default();
            if flag.name != ROUTING_MARK {
                return (flag.name, value);
            }
            let mark = value
                .to_string_lossy()
                .parse::<isize>()
                .unwrap_or_else(|error| match error.kind() {
                    IntErrorKind::PosOverflow => isize::MAX,
                    IntErrorKind::NegOverflow => isize::MIN,
                    _ => 0,
                });
            (flag.name, mark.to_string().into())
        })
        .collect()
}

fn parse_mark(value: &str) -> Result<isize, &'static str> {
    let (sign, text) = match value.as_bytes().first() {
        Some(b'+' | b'-') => value.split_at(1),
        _ => ("", value),
    };
    let (base, digits, prefix) = match text.as_bytes() {
        [b'0', b'x' | b'X', ..] => (16, &text[2..], true),
        [b'0', b'o' | b'O', ..] => (8, &text[2..], true),
        [b'0', b'b' | b'B', ..] => (2, &text[2..], true),
        [b'0', ..] => (8, text, false),
        _ => (10, text, false),
    };
    let digits = if prefix {
        digits.strip_prefix('_').unwrap_or(digits)
    } else {
        digits
    };
    if digits
        .split('_')
        .any(|part| part.is_empty() || !part.chars().all(|ch| ch.is_digit(base)))
    {
        return Err("parse error");
    }
    let number = format!("{sign}{}", digits.replace('_', ""));
    isize::from_str_radix(&number, base).map_err(|_| "value out of range")
}

fn usage() {
    let program = std::env::args_os().next().unwrap_or_default();
    eprintln!("Usage of {}:", program.to_string_lossy());
    let mut entries = BTreeMap::new();
    let defaults = defaults();
    for flag in VALUE_FLAGS {
        let default = &defaults[flag.name];
        let (kind, default) = if flag.name == ROUTING_MARK {
            (
                "int",
                (default != "0").then(|| default.to_string_lossy().into_owned()),
            )
        } else {
            (
                "string",
                (!default.is_empty()).then(|| quote_diagnostic(&default.to_string_lossy())),
            )
        };
        let default = default.map_or_else(String::new, |value| format!(" (default {value})"));
        entries.insert(
            flag.name,
            format!(
                "  -{} {kind}\n    \t{}{default}",
                flag.name, flag.description
            ),
        );
    }
    for (name, description) in BOOL_FLAGS {
        entries.insert(name, format!("  -{name}\t{description}"));
    }
    for entry in entries.into_values() {
        eprintln!("{entry}");
    }
}
