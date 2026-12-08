# Mahoro Port Handoff (Phase 0 Complete)

## Where the Port Stands

- **Completed Phase**: **Phase 0**（地基、契约录制、Front Door 与 6 份高风险依赖一手调研）
- **Reference Baseline**: `reference/mihomo` (`Meta` @ `0455d0d28c4526937380505153e65a843d8612e8`, built at `reference/mihomo/bin/mihomo` with `-tags with_gvisor`)
- **Workspace Health**: 13 crates in `crates/`, `cargo fmt --all -- --check`, `cargo clippy --workspace --all-targets -- -D warnings`, and `cargo test --workspace` all passing with 0 warnings
- **Whole-App Replay**: `20/20` CLI cases passing against `rust/app` Front Door
- **Fallback Rate**: `100.0%` (`20/20` still routed to `reference/mihomo/bin/mihomo`)
- **Units Ported**: `0 / 187`
- **Obligations Standing (`rust-anything obligations . --check`)**: `22` blockers (`16` root-level CLI flags where cases put options before subcommands + `6` unattested Go detector families; `0` waived, `0` attested, `0` bound)

## Next Phase & First Unit

- **Next Phase**: **Phase 1 / Wave 1A**（基础纯算法叶子单元与离线子命令）
- **Recommended First Unit**: `component/wildcard/`（Wave 0, 58 LOC, readiness 100, cgo-bridgeable）→ 随后推进 `component/cidr/`、`component/trie/`、`component/age/`、`component/generator/`、`rules/provider/`（`.mrs`）并接入 `rust/app` Front Door。
- **Before Porting Any Unit**:
  1. Read `rust/RULES.md` (run `rust-anything rules .`) and relevant `rust/research/*.md` report.
  2. Claim the unit in `rust/MAP.md`.
  3. Commit after every completed step (`git commit` per step, per user preference).

## Key References

- Full Phased Plan: [docs/phased-plan.md](../docs/phased-plan.md)
- Migration Map & 187-Unit Table: [rust/MAP.md](MAP.md)
- Decisions (ADR-001 ~ ADR-010): [rust/DECISIONS.md](DECISIONS.md)
- Domain Glossary: [rust/GLOSSARY.md](GLOSSARY.md)
- Last Replay Report: [rust/app-cases/replay-report.md](app-cases/replay-report.md)
- Primary-Source Research Reports:
  - [rust/research/yaml-and-structure.md](research/yaml-and-structure.md)
  - [rust/research/mrs-and-geodata.md](research/mrs-and-geodata.md)
  - [rust/research/utls-and-reality.md](research/utls-and-reality.md)
  - [rust/research/quic-and-congestion.md](research/quic-and-congestion.md)
  - [rust/research/tun-and-smoltcp.md](research/tun-and-smoltcp.md)
  - [rust/research/vpn-protocols.md](research/vpn-protocols.md)

## Skill to Load Next

- Load `rust-anything` (`.agents/plugins/rust-anything/skills/rust-anything/SKILL.md`), `whole-app.md`, and `languages/go.md`.
