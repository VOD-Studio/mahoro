#!/usr/bin/env bash
# Attach the test to a disposable copy of the pinned Go module.
set -euo pipefail
cd "$(dirname "$0")/../../.."
export GOPROXY=off
module=github.com/metacubex/zerotier-go
pinned="$(go -C reference/mihomo list -mod=readonly -m -f '{{.Dir}}' "$module")"
[[ "$pinned" == *-13fa6f45da5f ]]
scratch="$(mktemp -d)"
trap 'rm -rf "$scratch"' EXIT
export ZT_SCOPE_INPUT="$PWD/crates/mahoro-zerotier-transport/tests/records.jsonl"
export ZT_SCOPE_OUTPUT="$scratch/scope.jsonl"
cp -r "$pinned" "$scratch/pinned"
chmod -R u+w "$scratch/pinned"
cp rust/app-cases/fixtures/zerotier-transport-scope_test.go "$scratch/pinned/mahoro_scope_test.go"
cp reference/mihomo/go.mod "$scratch/probe.mod"
cp reference/mihomo/go.sum "$scratch/probe.sum"
go -C reference/mihomo mod edit -modfile="$scratch/probe.mod" -replace="$module=$scratch/pinned"
go -C reference/mihomo test -mod=readonly -modfile="$scratch/probe.mod" -run '^TestPhysicalTransportPathScopes$' -count=1 "$module" >&2
cat "$ZT_SCOPE_OUTPUT"
