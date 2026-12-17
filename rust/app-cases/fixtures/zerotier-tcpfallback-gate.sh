#!/usr/bin/env bash
# Verify the two values representable by rust-anything's Go bridge. Keep
# generated dispatchers, wrappers and recordings in a temporary checkout.
set -euo pipefail
cd "$(dirname "$0")/../../.."
unit="$PWD/crates/mahoro-zerotier-transport"
unset CARGO_TARGET_DIR
export GOPROXY=off CARGO_NET_OFFLINE=true
pinned="$(go -C reference/mihomo list -mod=readonly -m -f '{{.Dir}}' github.com/metacubex/zerotier-go)"
[[ "$pinned" == *-13fa6f45da5f ]]
scratch="$(mktemp -d)"
trap 'rm -rf "$scratch"' EXIT
cp -r "$pinned" "$scratch/original"
chmod -R u+w "$scratch/original"
bridge="$scratch/original/rust/tcpfallback-rs"
rust-anything analyze "$scratch/original" --lang go --json > "$scratch/analysis.json"
rust-anything bridge "$scratch/original" tcpfallback/ --end-state replace
rust-anything record "$bridge"

# rust-anything 5.2.0 omits time.Time's import for the unexported policy
# fields and creates an unused input reader in the zero-argument wrapper.
# Only repair the generated driver. The original and recordings stay intact.
python3 - "$bridge" "$unit" <<'PY'
import json
import sys
from pathlib import Path
bridge = Path(sys.argv[1])
manifest = bridge / "Cargo.toml"
manifest.write_text(manifest.read_text().replace(
    "[dependencies]", "[dependencies]\nmahoro-zerotier-transport = { path = " + json.dumps(sys.argv[2]) + " }"
) + "\n[workspace]\n")
driver = bridge / "go/tcpfallback.go"
source = driver.read_text()
if "time.Time" in source and '"time"' not in source:
    driver.write_text(source.replace("import (", 'import (\n\t"time"', 1))
dispatcher = bridge / "src/lib.rs"
source = dispatcher.read_text()
reader = "let r = &mut wire::Reader::new(input);"
hello = source.index("fn rust_anything_w_HelloRecord(")
end = source.index("port::hello_record()", hello)
dispatcher.write_text(source[:hello] + source[hello:end].replace(reader, reader.replace(" r ", " _r ")) + source[end:])
PY
cat > "$bridge/src/port.rs" <<'RS'
//! Adapter for the two values representable by rust-anything's generated dispatcher.
#![forbid(unsafe_code)]

use mahoro_zerotier_transport::tcpfallback::{self, Policy};

pub fn hello_record() -> Result<Vec<i64>, String> {
    Ok(tcpfallback::hello_record().into_iter().map(i64::from).collect())
}

// Go's encoding/json only exposes exported fields. The real policy is
// exercised through its public methods by the separate transport fixture.
#[derive(serde::Serialize)]
struct PolicyView {
    #[serde(skip)]
    _private: Policy,
}

pub fn new_policy(force: bool) -> Result<serde_json::Value, String> {
    serde_json::to_value(PolicyView { _private: Policy::new(force) }).map_err(|err| err.to_string())
}

#[cfg(test)]
mod tests {
    #[test]
    fn bridge_values() {
        assert_eq!(super::hello_record().unwrap(), [23, 3, 3, 0, 4, 1, 16, 0, 2]);
        assert!(super::Policy::new(true).force());
        assert!(!super::Policy::new(false).force());
    }
}
RS
rustfmt --edition 2024 "$bridge/src/port.rs"
for stage in build diff bench shadow gate; do
    rust-anything "$stage" "$bridge"
done
