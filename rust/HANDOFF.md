# Mahoro Port Handoff (Phase 1 Batch 3 / Wave 1D Complete)

## Where the Port Stands

- **Completed**: **Phase 0** + **Phase 1 Batch 1–3 (Wave 1A–1D Core Backbone)** — **21 / 187 units done** (+ `rules/provider` MRSv1 codec & dump wired):
  - `mahoro-common`: `murmur3` (gate 109/109 exact), `constant/` & `constant/features/` (`Metadata`, `Network`, `InboundType`, `TunnelMode`, `DnsMode`, `FindProcessMode`, `LogLevel`, `RuleType`), `common/yaml/` (`serde-saphyr` YAML v3 compat), `common/structure/` (`DynValue` + `StructureDecoder` weak coercion)
  - `mahoro-crypto`: `component/age/` (X25519 + ML-KEM-768 PQ, wired into `rust/app`), `component/generator/` (`uuid`/`ss-password`/`reality-keypair`/`wg-keypair`, wired into `rust/app`)
  - `mahoro-rules`: `component/wildcard/` (gate 272/272 exact), `component/cidr/` (MRSv1 wire exact), `component/trie/` (`DomainTrie` + LOUDS `DomainSet` 58-byte MRSv1 wire exact), `rules/provider/` (MRSv1 codec + `DumpMrs` + `convert-ruleset mrs` wired), `component/geodata/strmatcher/`, `component/geodata/router/` (prost protobuf), `component/geodata/` + `standard/` + `memconservative/`, `component/mmdb/` (multi-schema GeoIP + ASN), `rules/wrapper/`, `rules/common/` (all 21 rule types incl. `fancy-regex`), `rules/logic/` (`AND`/`OR`/`NOT`/`SUB-RULE`), `rules/` (`ParseRule`)
  - `mahoro-core`: `config/` (all 65 top-level YAML keys, `DefaultRawConfig` defaults, `age` pre-decryption, `custom-certifactes`, rule/sub-rule/adapter validation, wired into `rust/app` `-t`)
- **Workspace Health**: `cargo fmt --check`, `cargo clippy --workspace --all-targets -- -D warnings`, `cargo test --workspace` (**31/31** passing) all green with 0 warnings.
- **Whole-App Replay**: **20/20** CLI cases passing against `rust/app` Front Door ([replay-report.md](app-cases/replay-report.md))
- **Fallback Rate**: **35.0%** (`7/20`, down from `100.0%` → `90.0%` → `70.0%` → `35.0%`):
  - Remaining 7 fallbacks: 4 `convert-ruleset` `.mrs` write cases (zstd framing policy), 2 negative `-t` cases (exact Go `yaml.v3`/`base64` error text), 1 `-v` case (reference Go build string).
- **Obligations Standing (`rust-anything obligations . --check`)**: `22` blockers (`16` root CLI flags + `6` unattested Go detector families; `0` waived, `0` attested, `0` bound)

## Next Phase

- **Recommended Next**: Enter **Phase 2 (Production MVP Kernel)** — Wave 2A–2E:
  1. **Wave 2A**: Async runtime (`tokio`), `mahoro-net` (`Dialer`, socket options, `ProcessFinder`, `Sniffer`), `mahoro-core` `redb` cache (`mahoro-cache.redb`) & connection/traffic stats (`tunnel/statistic`).
  2. **Wave 2B**: `mahoro-dns` (`Resolver` UDP/TCP/DoT/DoH/DoQ, `FakeIpPool`, `Hosts`).
  3. **Wave 2C–2D**: `mahoro-tls` (`rustls` + `utls-boring` + Reality), `mahoro-outbound` (12 core outbounds + proxy groups + subscription `common/convert`), `mahoro-inbound` (`HTTP`/`SOCKS`/`Mixed`), `mahoro-core::tunnel`.
  4. **Wave 2E**: `mahoro-api` (`axum` External Controller REST/WS API — 18 route groups + `app record --http` verification).
- **Commit Rule**: Commit atomically after every completed step.

## Key References

- Full Phased Plan: [docs/phased-plan.md](../docs/phased-plan.md)
- Migration Map: [rust/MAP.md](MAP.md)
- Decisions (ADR-001 ~ ADR-010): [rust/DECISIONS.md](DECISIONS.md)
- Domain Glossary: [rust/GLOSSARY.md](GLOSSARY.md)
- Research Reports: `rust/research/*.md`

## Skill to Load Next

- Load `rust-anything` (`.agents/plugins/rust-anything/skills/rust-anything/SKILL.md`), `whole-app.md`, and `languages/go.md`.
