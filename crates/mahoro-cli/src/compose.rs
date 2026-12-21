//! Whole-profile refresh. Only the operator's recipe and base are trusted.
//! Never feed an unfiltered source to the config parser or a resource loader.

mod controller;
mod patch;
mod restrict;

use std::fmt::Write as _;
use std::fs::File;
use std::io::{self, Read};
use std::path::Path;

use mahoro_common::structure::DynValue as Value;
use mahoro_core::tunnel::{ConfigTest, TestProgress};
use mahoro_inbound::runtime::Access;

const HELP: &str = r#"Usage: mahoro compose (preview|apply) RECIPE SOURCE

Start the daemon with a trusted config.yaml (mahoro -d . -f config.yaml):
  external-controller: 127.0.0.1:9090
  secret: "replace-with-your-own-random-token"
  mixed-port: 7890
  dns: {enable: false}
  rules: ['MATCH,REJECT']

RECIPE is a separate trusted local YAML file (paths relative to RECIPE):
  base: config.yaml
  home: .
  allow: [proxies, proxy-groups, rules]
  patches:
    - {op: prepend, path: [rules], value: ['DOMAIN,local.example,DIRECT']}
    - {op: set, path: [dns, enable], value: true}

SOURCE is an untrusted whole YAML profile (file or - for stdin), e.g.:
  proxies: [{name: edge, type: socks5, server: proxy.example, port: 1080}]
  proxy-groups: [{name: exit, type: select, proxies: [edge]}]
  rules: ['MATCH,exit']
  mixed-port: 8181   # withheld; config.yaml owns listeners and credentials

  mahoro compose preview recipe.yaml incoming.yaml
  mahoro compose apply recipe.yaml incoming.yaml
  # For subscriptions, finish fetching before applying, e.g. in a private directory:
  curl -fsS --proto '=https' --max-filesize 2097152 "$URL" -o incoming.yaml &&
    mahoro compose apply recipe.yaml incoming.yaml

Every refresh starts from base. Each allow entry is an exact, required replacement:
proxies, proxy-groups, rules, sub-rules, mode, unified-delay, dns.nameserver.
Grant proxy-groups.url in addition to proxy-groups ONLY to trust probe URLs.
dns.nameserver only replaces that list in an existing base dns mapping; it
does not delegate dns.enable, listen or any other DNS setting. Rule references
can use local providers. Limit: 64 sub-rule chains and 64 '(' per rule.
All other source fields are withheld. Providers, imports, host configuration,
certificates, scripts and modules stay local. Proxy options are restricted to
built-in wire settings (no plugins, files, insecure TLS or interface overrides).
Unknown or unsafe options inside imported entries abort the entire operation.

Patches run last, in order. Paths are lists of literal mapping keys, never array
indices. set replaces an existing value, add creates a missing leaf, remove
requires an existing key and no value. prepend/append take lists, preserve order
and require existing lists. No implicit merging, parent creation or null deletion.
Controller and non-forced listener settings belong in base, not patches.
Use one UTF-8 YAML mapping per input (2 MiB max); quote string credentials and
numeric-looking names. YAML aliases and merges expand within each document
BEFORE filtering. Null is forbidden in grants, imported values and patches.

Preview compares against base, redacts values and never contacts the Controller,
fetches resources or starts listeners. Validation uses local data under home
(default: recipe directory; match the daemon's -d). Preinstall required geodata.
Apply sends the same validated document once via non-forced PUT /configs to
base's literal loopback external-controller with its non-empty secret (2 MiB
request limit). Standard Controller reload semantics retain active ports and
Controller credentials. Only the running config changes; keep the same trusted
base and recipe across refreshes. Input, policy and validation errors never send
a request. A rejected reload leaves the previous generation active. If the reply
is lost, check the daemon before retrying. Stdin cannot detect a producer exit
status: only supply a complete, successfully fetched profile."#;

const MAX_BYTES: usize = 2 * 1024 * 1024;

type Result<T, E = String> = std::result::Result<T, E>;

pub(super) fn run(args: &[String]) -> Result<(), (u8, String)> {
    match args {
        [flag] if matches!(flag.as_str(), "-h" | "--help") => {
            println!("{HELP}");
            Ok(())
        }
        [action, recipe, source] if matches!(action.as_str(), "preview" | "apply") => {
            execute(Path::new(recipe), source, action == "apply")
                .map_err(|error| (1, format!("compose: {error}")))
        }
        _ => Err((2, HELP.into())),
    }
}

fn execute(recipe: &Path, source: &str, apply: bool) -> Result<()> {
    let directory = recipe
        .parent()
        .filter(|path| !path.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let Value::Map(mut recipe) = file(recipe, "recipe")? else {
        return Err("expected a recipe mapping".into());
    };
    let Some(Value::String(base)) = recipe.shift_remove("base") else {
        return Err("recipe requires a local base path".into());
    };
    let home = match recipe.shift_remove("home") {
        Some(Value::String(path)) => directory.join(path),
        None => directory.to_owned(),
        _ => return Err("expected a local home path".into()),
    };
    let home = std::path::absolute(home).map_err(|_| "invalid home path")?;
    let allow = recipe.shift_remove("allow").ok_or("missing recipe allow")?;
    let patches = recipe.shift_remove("patches");
    if !recipe.is_empty() {
        return Err("unknown recipe option".into());
    }
    let mut profile = file(&directory.join(base), "base")?;
    let incoming = if source == "-" {
        document(io::stdin().lock(), "source")?
    } else {
        file(Path::new(source), "source")?
    };
    let mut report = String::new();
    restrict::import(&mut profile, incoming, &allow, &mut report)?;
    if let Some(patches) = patches {
        patch::apply(&mut profile, patches, &mut report)?;
    }
    // JSON is YAML with explicit strings and no executable tags or alias syntax.
    // Serialize only once: validation and the Controller see identical bytes.
    let payload = serde_json::to_string(&profile).map_err(|_| "cannot encode profile")?;
    drop(profile);
    let request = controller::request(&payload)?;
    let mut progress = TestProgress::default();
    let test = ConfigTest::parse(payload.as_bytes(), &home, &mut progress)
        .map_err(|_| "composed profile failed validation (configuration, adapters or rules)")?;
    drop(payload);
    let config = test.config();
    crate::executor::ensure_supported_inbounds(config)
        .and_then(|()| crate::check_controller(&config.raw))
        .and_then(|()| Access::new(&config.raw))
        .map_err(|_| "composed profile failed listener validation")?;
    let target = apply
        .then(|| controller::Target::from_base(&config.raw))
        .transpose()?;
    // Unlike `-t`, do not call prepare_geodata or initialize any providers.
    test.build(&home, &mut progress)
        .map_err(|_| "offline validation failed (DNS, local geodata, providers or sniffer)")?;
    if let Some(target) = target {
        target.reload(&request)?;
        println!("{report}Applied to the running daemon.");
    } else {
        println!("{report}Validated offline; no changes applied.");
    }
    Ok(())
}

fn file(path: &Path, label: &str) -> Result<Value> {
    let file = File::open(path).map_err(|_| format!("cannot open {label} file"))?;
    document(file, label)
}

fn document(input: impl Read, label: &str) -> Result<Value> {
    let mut text = String::new();
    input
        .take(MAX_BYTES as u64 + 1)
        .read_to_string(&mut text)
        .map_err(|_| format!("cannot read {label} as UTF-8"))?;
    if text.len() > MAX_BYTES {
        return Err(format!("{label} exceeds 2 MiB"));
    }
    // The compatibility reader intentionally ignores a second document. Do not
    // let a truncated feed or a second recipe hide behind that convention here.
    let mut started = false;
    let mut ended = false;
    for line in text.split(['\r', '\n']) {
        let line = line.trim_start_matches('\u{feff}');
        if line.trim_start().starts_with('#') || line.trim().is_empty() {
            continue;
        }
        let marker = line.split_ascii_whitespace().next();
        if ended || (started && line.starts_with("---") && marker == Some("---")) {
            return Err(format!("expected one {label} document"));
        }
        if line.starts_with("...") && marker == Some("...") {
            let tail = line[3..].trim_start();
            if !tail.is_empty() && !tail.starts_with('#') {
                return Err(format!("invalid {label} document end"));
            }
            ended = true;
        }
        started = true;
    }
    match mahoro_common::yaml::from_str(&text) {
        Ok(value @ Value::Map(_)) => Ok(value),
        _ => Err(format!("invalid {label}: expected a YAML mapping")),
    }
}

fn valid_value(value: &Value) -> bool {
    match value {
        Value::Null => false,
        Value::Seq(items) => items.iter().all(valid_value),
        Value::Map(map) => !map.contains_key("<<") && map.values().all(valid_value),
        _ => true,
    }
}

fn shape(value: &Value) -> String {
    match value {
        Value::Seq(items) => format!("list({})", items.len()),
        Value::Map(map) => format!("map({})", map.len()),
        _ => "[redacted]".into(),
    }
}

fn diff(report: &mut String, before: Option<&Value>, after: Option<&Value>) {
    let describe = |value: Option<&Value>| value.map_or_else(|| "absent".into(), shape);
    if before == after {
        writeln!(report, "unchanged {}", describe(after)).unwrap();
    } else {
        writeln!(report, "{} -> {}", describe(before), describe(after)).unwrap();
    }
}
