# Mahoro Port Handoff (Phase 1 Batch 1 Complete)

## Where the Port Stands

- **Completed**: **Phase 0** + **Phase 1 Batch 1 (Wave 1A–1B)**:
  - `component/wildcard/` (`rust/units/wildcard-rs` gate pass 272/272 exact + `mahoro-rules::wildcard`)
  - `common/murmur3/` (`rust/units/murmur3-rs` gate pass 109/109 exact + `mahoro-common::murmur3`)
  - `component/cidr/` (`mahoro-rules::cidr`, MRSv1 byte-exact wire interop verified against mihomo)
  - `component/trie/` (`mahoro-rules::trie`, `DomainTrie` + LOUDS `DomainSet` 58-byte MRSv1 byte-exact interop verified against mihomo)
  - `component/age/` (`mahoro-crypto::age` X25519 + ML-KEM-768 PQ hybrid, wired into `rust/app` with `RUST_ANYTHING_UNIT_AGE` kill switch)
  - `component/generator/` (`mahoro-crypto::generator` `uuid`/`ss-password`/`reality-keypair`/`wg-keypair`, wired into `rust/app` with `RUST_ANYTHING_UNIT_GENERATE` kill switch; `ech-keypair`/`vless-*`/`sudoku-keypair` cleanly defer until Phase 2/4)
- **Workspace Health**: `cargo fmt --check`, `cargo clippy --workspace --all-targets -- -D warnings`, `cargo test --workspace` (16/16 passing) all green with 0 warnings.
- **Whole-App Replay**: `20/20` CLI cases passing against `rust/app` Front Door ([replay-report.md](app-cases/replay-report.md))
- **Fallback Rate**: **70.0%** (`14/20`, down from `100.0%`)
- **Units Ported**: **6 / 187**
- **Obligations Standing (`rust-anything obligations . --check`)**: `22` blockers (`16` root CLI flags + `6` unattested Go detector families; `0` waived, `0` attested, `0` bound)

## Next Batch & Units

- **Next**: **Phase 1 Batch 2 (Wave 1C)** — MRSv1 (`rules/provider/` `convert-ruleset` wired into `rust/app` → expected fallback rate drops to **50.0% (10/20)**!), `component/mmdb/`, `component/geodata/` (`router`, `standard`, `memconservative`, `strmatcher`), and remaining Wave 0–1 common primitives.
- **Commit Rule**: Commit atomically after every completed step (`git commit` per unit/milestone).

## Key References

- Full Phased Plan: [docs/phased-plan.md](../docs/phased-plan.md)
- Migration Map: [rust/MAP.md](MAP.md)
- Decisions (ADR-001 ~ ADR-010): [rust/DECISIONS.md](DECISIONS.md)
- Domain Glossary: [rust/GLOSSARY.md](GLOSSARY.md)
- Research Reports: `rust/research/{yaml-and-structure,mrs-and-geodata,utls-and-reality,quic-and-congestion,tun-and-smoltcp,vpn-protocols}.md`

## Skill to Load Next

- Load `rust-anything` (`.agents/plugins/rust-anything/skills/rust-anything/SKILL.md`), `whole-app.md`, and `languages/go.md`.
