# Mahoro Port Handoff (Phase 1 Batch 2 / Wave 1C Complete)

## Where the Port Stands

- **Completed**: **Phase 0** + **Phase 1 Batch 1–2 (Wave 1A–1C)** — **12 / 187 units done** (+ `rules/provider` MRSv1 codec & dump wired):
  - `component/wildcard/` (`rust/units/wildcard-rs` gate pass 272/272 exact + `mahoro-rules::wildcard`)
  - `common/murmur3/` (`rust/units/murmur3-rs` gate pass 109/109 exact + `mahoro-common::murmur3`)
  - `component/cidr/` (`mahoro-rules::cidr`, MRSv1 byte-exact wire interop)
  - `component/trie/` (`mahoro-rules::trie`, `DomainTrie` + LOUDS `DomainSet` 58-byte MRSv1 byte-exact interop)
  - `component/age/` (`mahoro-crypto::age` X25519 + ML-KEM-768 PQ, wired into `rust/app`)
  - `component/generator/` (`mahoro-crypto::generator` `uuid`/`ss-password`/`reality-keypair`/`wg-keypair`, wired into `rust/app`)
  - `rules/provider/` (in_progress: `mahoro-rules::mrs` full MRSv1 encoder/decoder + `DumpMrs` + `convert-ruleset` mrs export wired; dynamic HTTP fetcher in Phase 2)
  - `component/geodata/strmatcher/` (`mahoro-rules::strmatcher` Full/Substr/Domain/Regex + `MatcherGroup`)
  - `component/geodata/router/` (`mahoro-rules::geodata::router` prost protobuf schema + Succinct/Mph/GeoIP matchers)
  - `component/geodata/` + `standard/` + `memconservative/` (`mahoro-rules::geodata::loader` standard + streaming seek varint decoder + `@attr` + `!` negation)
  - `component/mmdb/` (`mahoro-rules::mmdb` GeoIP2/GeoLite2 + `sing-geoip` + `Meta-geoip0` + GeoLite2/DBIP/ipinfo ASN)
- **Workspace Health**: `cargo fmt --check`, `cargo clippy --workspace --all-targets -- -D warnings`, `cargo test --workspace` (24/24 passing) all green with 0 warnings.
- **Whole-App Replay**: `20/20` CLI cases passing against `rust/app` Front Door ([replay-report.md](app-cases/replay-report.md))
- **Fallback Rate**: **70.0%** (`14/20`, down from `100.0%`; note 4 `convert-ruleset` `.mrs` write cases currently defer to `reference/mihomo` because `libzstd` compressed container bytes differ from Go `klauspost/compress/zstd` even though decompressed payloads are 100% byte-identical)
- **Obligations Standing (`rust-anything obligations . --check`)**: `22` blockers (`16` root CLI flags + `6` unattested Go detector families; `0` waived, `0` attested, `0` bound)

## Next Batch & Units

- **Next**: **Phase 1 Batch 3 (Wave 1D)** — `mahoro-common` (`Metadata`, `constant`, `common/structure` weak-typed YAML decoder), `mahoro-rules` full 21 rule types (`rules/common/`) + logic rules (`AND`/`OR`/`NOT` in `rules/logic/`) + rule parser (`rules/`), and `mahoro-core` YAML config schema (`config/` — all 65 top-level keys) + wiring `-t` & `-v` into `rust/app` Front Door.
- **Commit Rule**: Commit atomically after every completed step (`git commit` per unit/milestone).

## Key References

- Full Phased Plan: [docs/phased-plan.md](../docs/phased-plan.md)
- Migration Map: [rust/MAP.md](MAP.md)
- Decisions (ADR-001 ~ ADR-010): [rust/DECISIONS.md](DECISIONS.md)
- Domain Glossary: [rust/GLOSSARY.md](GLOSSARY.md)
- Research Reports: `rust/research/{yaml-and-structure,mrs-and-geodata,utls-and-reality,quic-and-congestion,tun-and-smoltcp,vpn-protocols}.md`

## Skill to Load Next

- Load `rust-anything` (`.agents/plugins/rust-anything/skills/rust-anything/SKILL.md`), `whole-app.md`, and `languages/go.md`.
