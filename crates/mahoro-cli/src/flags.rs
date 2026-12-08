use std::collections::BTreeMap;

use mahoro_core::config::RawConfig;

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
        description: "override external UI directory",
    },
    Flag {
        name: "ext-ctl",
        env: "CLASH_OVERRIDE_EXTERNAL_CONTROLLER",
        description: "override external controller address",
    },
    Flag {
        name: "ext-ctl-tls",
        env: "CLASH_OVERRIDE_EXTERNAL_CONTROLLER_TLS",
        description: "override external controller TLS address",
    },
    Flag {
        name: "ext-ctl-unix",
        env: "CLASH_OVERRIDE_EXTERNAL_CONTROLLER_UNIX",
        description: "override external controller Unix socket",
    },
    Flag {
        name: "ext-ctl-pipe",
        env: "CLASH_OVERRIDE_EXTERNAL_CONTROLLER_PIPE",
        description: "override external controller named pipe",
    },
    Flag {
        name: "ext-ctl-routing-mark",
        env: "CLASH_OVERRIDE_EXTERNAL_CONTROLLER_ROUTING_MARK",
        description: "override external controller routing mark",
    },
    Flag {
        name: "secret",
        env: "CLASH_OVERRIDE_SECRET",
        description: "override secret for REST API",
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
    ("h", "show help"),
    ("help", "show help"),
    ("m", "set geodata mode"),
    ("t", "test configuration and exit"),
    ("v", "show version and exit"),
    ("compat-version", "use the Mihomo Meta version prefix"),
];

pub struct Flags {
    values: BTreeMap<&'static str, String>,
    switches: BTreeMap<&'static str, bool>,
}

impl Flags {
    pub fn parse(args: &[String]) -> Result<Self, String> {
        let mut values: BTreeMap<_, _> = VALUE_FLAGS
            .iter()
            .map(|flag| {
                let value = std::env::var(flag.env).unwrap_or_default();
                (flag.name, value)
            })
            .collect();
        if values["ext-ctl-routing-mark"].parse::<i32>().is_err() {
            values.insert("ext-ctl-routing-mark", String::new());
        }

        let mut switches = BTreeMap::new();
        let mut args = args.iter();
        while let Some(arg) = args.next() {
            if matches!(arg.as_str(), "-" | "--") || !arg.starts_with('-') {
                break;
            }
            let input = arg.strip_prefix("--").unwrap_or(&arg[1..]);
            let (key, inline) = input
                .split_once('=')
                .map_or((input, None), |(name, value)| (name, Some(value)));
            if let Some(&(name, _)) = BOOL_FLAGS.iter().find(|(name, _)| *name == key) {
                let enabled = match inline {
                    None | Some("1" | "t" | "T" | "true" | "TRUE" | "True") => true,
                    Some("0" | "f" | "F" | "false" | "FALSE" | "False") => false,
                    Some(value) => {
                        return Err(format!("invalid boolean value {value:?} for -{name}"));
                    }
                };
                switches.insert(name, enabled);
            } else if let Some(flag) = VALUE_FLAGS.iter().find(|flag| flag.name == key) {
                let value = inline
                    .or_else(|| args.next().map(String::as_str))
                    .ok_or_else(|| format!("flag needs an argument: -{}", flag.name))?;
                if flag.name == "ext-ctl-routing-mark" && value.parse::<i32>().is_err() {
                    return Err(format!("invalid value {value:?} for -{}", flag.name));
                }
                values.insert(flag.name, value.to_owned());
            } else {
                return Err(format!("flag provided but not defined: -{key}"));
            }
        }
        Ok(Self { switches, values })
    }

    pub fn value(&self, key: &str) -> &str {
        self.values.get(key).map_or("", String::as_str)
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
        if let Ok(mark) = self.value("ext-ctl-routing-mark").parse::<i32>()
            && mark != 0
        {
            raw.external_controller_routing_mark = mark;
        }
        if self.enabled("m") {
            raw.geodata_mode = true;
        }
    }
}

pub fn usage() {
    println!("Usage: mahoro [flags] | age | generate | convert-ruleset");
    for flag in VALUE_FLAGS {
        println!("  -{}  {}", flag.name, flag.description);
    }
    for (name, description) in BOOL_FLAGS {
        println!("  -{name}  {description}");
    }
}
