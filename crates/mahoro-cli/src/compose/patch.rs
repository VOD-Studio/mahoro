//! Trusted operations run on the filtered tree. No path is interpreted as a
//! glob, array offset, reference into the source, or replacement expression.

use std::fmt::Write as _;

use super::{Result, Value, diff, restrict, valid_value};

pub(super) fn apply(profile: &mut Value, patches: Value, report: &mut String) -> Result<()> {
    let Value::Seq(patches) = patches else {
        return Err("patches must be a list".into());
    };
    for (index, patch) in patches.into_iter().enumerate() {
        write!(report, "local patch[{index}] ").unwrap();
        edit(profile, patch, report).map_err(|why| format!("local patch[{index}]: {why}"))?;
    }
    Ok(())
}

fn edit(mut parent: &mut Value, patch: Value, report: &mut String) -> Result<(), &'static str> {
    let Value::Map(mut patch) = patch else {
        return Err("expected a patch mapping");
    };
    let (Some(Value::String(op)), Some(Value::Seq(path))) =
        (patch.shift_remove("op"), patch.shift_remove("path"))
    else {
        return Err("expected op and a path of mapping keys");
    };
    let value = patch.shift_remove("value");
    if !patch.is_empty() || value.as_ref().is_some_and(|v| !valid_value(v)) {
        return Err("unknown option, null or literal merge key");
    }
    let mut keys = path.iter().map(|part| match part {
        Value::String(key) if !key.is_empty() && key != "<<" => Ok(key.as_str()),
        _ => Err("expected non-empty literal mapping keys"),
    });
    let leaf = keys.next_back().ok_or("path must not be empty")??;
    let root = match path.first() {
        Some(Value::String(key)) => key.as_str(),
        _ => return Err("expected mapping key"),
    };
    if root.starts_with("external-controller")
        || matches!(
            root,
            "secret"
                | "port"
                | "socks-port"
                | "mixed-port"
                | "redir-port"
                | "tproxy-port"
                | "ss-config"
                | "vmess-config"
                | "tuic-server"
                | "allow-lan"
                | "bind-address"
                | "skip-auth-prefixes"
                | "lan-allowed-ips"
                | "lan-disallowed-ips"
        )
    {
        return Err("field is fixed by the running Controller; configure it at startup");
    }
    for key in keys {
        let Value::Map(map) = parent else {
            return Err("paths traverse mappings only");
        };
        parent = map.get_mut(key?).ok_or("missing parent mapping")?;
    }
    let Value::Map(map) = parent else {
        return Err("paths traverse mappings only");
    };
    write!(report, "{op} {}: ", restrict::label(root)).unwrap();
    match (op.as_str(), value) {
        ("set" | "add", Some(value)) => {
            let before = map.get(leaf);
            if before.is_some() != (op == "set") {
                return Err("set requires an existing key; add requires a missing key");
            }
            diff(report, before, Some(&value));
            map.insert(leaf.to_owned(), value);
        }
        ("remove", None) => {
            let before = map.shift_remove(leaf).ok_or("missing key")?;
            diff(report, Some(&before), None);
        }
        ("prepend" | "append", Some(Value::Seq(items))) => {
            let Some(Value::Seq(target)) = map.get_mut(leaf) else {
                return Err("expected an existing list");
            };
            let before = target.len();
            if op == "prepend" {
                target.splice(..0, items);
            } else {
                target.extend(items);
            }
            writeln!(report, "list({before}) -> list({})", target.len()).unwrap();
        }
        _ => return Err("invalid operation or value"),
    }
    Ok(())
}
