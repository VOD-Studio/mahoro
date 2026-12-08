# Mahoro Port Handoff (Phase 2 / Wave 2A–2B Complete)

## Where the Port Stands

- **Completed**: **Phase 0** + **Phase 1 Batch 1–3 (Core Backbone)** + **Phase 2 / Wave 2A–2B (Net, Sniffer, Cache, Stats, DNS/FakeIP)** — **35 / 187 units done** (+ `rules/provider/` MRSv1 & `dns/` UDP/TCP/Hosts/FakeIP/Policy/Cache):
  - `mahoro-common`: `murmur3` (gate 109/109), `constant/` & `constant/features/`, `common/yaml/`, `common/structure/`
  - `mahoro-crypto`: `component/age/` (X25519 + ML-KEM-768 PQ, wired), `component/generator/` (wired)
  - `mahoro-rules`: `wildcard` (gate 272/272), `cidr`, `trie` (`DomainTrie` + LOUDS `DomainSet`), `mrs` (MRSv1 wire exact), `strmatcher`, `geodata/*`, `mmdb`, `rules/wrapper`, `rules/common` (21 rule types), `rules/logic` (`AND`/`OR`/`NOT`/`SUB-RULE`), `rules/`
  - `mahoro-net`: `common/sockopt`, `component/keepalive`, `component/dialer` (async TCP/UDP + `tcp-concurrent` race), `component/auth` + `listener/auth`, `component/nat`, `constant/sniffer` + `component/sniffer` (TLS ClientHello, HTTP/1.1 Host, QUIC v1/v2 Initial AEAD+HP SNI)
  - `mahoro-core`: `config/` (65-key YAML + `-t` wired), `component/profile/` + `component/profile/cachefile/` (pure-Rust `redb` `mahoro-cache.redb` per ADR-009, 6 tables + 1 MiB eviction + corrupt recovery), `tunnel/statistic/` (`ConnectionManager`, `ConnectionTracker`, `/connections`, `/traffic`, `/memory` JSON)
  - `mahoro-dns`: `component/resolver/hosts/` (`HostsTable` + `/etc/hosts` mtime cache), `component/fakeip/` (IPv4/IPv6 CIDR pools + LRU + blacklist/whitelist filter), `component/resolver/` + `dns/` core (async UDP/TCP via `hickory-proto`, `nameserver-policy`, TTL cache, raw wire `exchange`)
- **Workspace Health**: `cargo fmt --check`, `cargo clippy --workspace --all-targets -- -D warnings`, `cargo test --workspace` (**44/44** passing) all green with 0 warnings.
- **Whole-App Replay**: **20/20** CLI cases passing against `rust/app` Front Door ([replay-report.md](app-cases/replay-report.md))
- **Fallback Rate**: **35.0%** (`7/20`).
- **Obligations Standing (`rust-anything obligations . --check`)**: `22` blockers (`16` root CLI flags + `6` unattested Go detector families; `0` waived, `0` attested, `0` bound).

## Next Phase (Wave 2C–2E)

1. **Wave 2C (`mahoro-tls` + `mahoro-transport` + encrypted DNS)**:
   - `component/ca/`, `component/tls/` (`rustls` default + `utls-boring` feature + Reality + ECH parser)
   - Upgrade `mahoro-dns` with DoT (`tls://`), DoH (`https://`), DoQ (`quic://`), and DoH3 (`h3://`)
   - Transports: `socks4`, `socks5`, `ws`, `grpc`/`gun`, `httpupgrade`/`xhttp`, `shadowsocks` AEAD/2022, `vmess`, `vless` (+ Vision), `trojan`, `tuic`, `hysteria2`
2. **Wave 2D (`mahoro-outbound` + `mahoro-inbound` + `mahoro-core::tunnel`)**:
   - `adapter/`, `adapter/outbound/` (12 core outbounds: `DIRECT`, `REJECT`, `PASS`, `HTTP`, `SOCKS5`, `SS`, `VMess`, `VLESS`, `Trojan`, `Hysteria2`, `TUIC`, `AnyTLS`), `adapter/outboundgroup/` (`Selector`, `URLTest`, `Fallback`, `LoadBalance`, `Relay`)
   - `listener/http/`, `listener/socks/`, `listener/mixed/`, `tunnel/` end-to-end TCP/UDP relay
3. **Wave 2E (`mahoro-api` + `hub/route/` + `app record --http`)**:
   - Full `axum` External Controller REST/WS API (18 route groups, Bearer secret auth, CORS)
   - Record HTTP API cases against `reference/mihomo` via `rust-anything app record` and verify parity
- **Commit Rule**: Commit atomically after every completed step.

## Key References

- Full Phased Plan: [docs/phased-plan.md](../docs/phased-plan.md)
- Migration Map: [rust/MAP.md](MAP.md)
- Decisions (ADR-001 ~ ADR-010): [rust/DECISIONS.md](DECISIONS.md)
- Domain Glossary: [rust/GLOSSARY.md](GLOSSARY.md)
- Research Reports: `rust/research/*.md`
