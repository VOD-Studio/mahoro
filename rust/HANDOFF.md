# Mahoro Port Handoff (Phase 2 / Wave 2D Complete — End-to-End Proxy Data Plane MVP)

## Where the Port Stands

- **Completed**: **Phase 0** + **Phase 1 Batch 1–3** + **Phase 2 / Wave 2A–2D** — **52 / 187 units done** (+ `rules/provider/` MRSv1, `dns/` UDP/TCP/DoT/DoH, `adapter/outbound/` 10 core outbounds):
  - `mahoro-common`: `murmur3` (gate 109/109), `constant/*`, `common/yaml`, `common/structure`
  - `mahoro-crypto`: `component/age` (X25519 + ML-KEM-768 PQ, wired), `component/generator` (wired)
  - `mahoro-rules`: `wildcard` (gate 272/272), `cidr`, `trie`, `mrs`, `strmatcher`, `geodata/*`, `mmdb`, `rules/*` (21 rule types + logic rules)
  - `mahoro-net`: `sockopt`, `keepalive`, `dialer`, `auth`, `nat`, `sniffer` (TLS/HTTP/QUIC v1 & v2 Initial)
  - `mahoro-tls`: `ca` (`webpki-roots` + custom PEM/DER CA + SHA-256 pin), `client` (`rustls`), `ech` (`ParseECHConfigList`)
  - `mahoro-dns`: `hosts`, `fakeip` (v4/v6 CIDR + LRU + filter), `resolver` (UDP/TCP/DoT/DoH + `nameserver-policy` + bootstrap + TTL cache)
  - `mahoro-transport`: `socks4`, `socks5`, `ws` (RFC 6455 + early-data + HTTPUpgrade), `shadowsocks` (AEAD + SS-2022 BLAKE3), `trojan`, `vless` (v0 1-RTT + Addons), `vmess` (AEAD)
  - `mahoro-outbound`: `adapter` (`ProxyAdapter` trait + `url_test_delay`), `outbound` (`DIRECT`/`REJECT`/`REJECT-DROP`/`PASS`/`HTTP`/`SOCKS5`/`SS`/`Trojan`/`VLESS`/`VMess` + `parse_proxy`), `group` (`Selector`/`URLTest`/`Fallback`/`LoadBalance` + nested builder + `GLOBAL`)
  - `mahoro-core`: `config` (65-key YAML + `-t` wired), `cache` (pure-Rust `redb` 6 tables), `stats` (`ConnectionManager`), `tunnel` (mode/rule/FakeIP/SNI router + cancellable bidirectional relay)
  - `mahoro-inbound`: `http` (CONNECT & plain HTTP + Basic auth), `socks` (SOCKS4/4a & SOCKS5), `mixed` (same-port auto-dispatch, verified end-to-end with real HTTP+SOCKS4+SOCKS5 relay)
- **Workspace Health**: `cargo fmt --check`, `cargo clippy --workspace --all-targets -- -D warnings`, `cargo test --workspace` (**64/64** passing) all green with 0 warnings.
- **Whole-App Replay**: **20/20** CLI cases passing against `rust/app` Front Door ([replay-report.md](app-cases/replay-report.md)), fallback **35.0% (7/20)**.
- **Obligations Standing (`rust-anything obligations . --check`)**: `22` blockers (`16` root CLI flags + `6` unattested Go detector families; `0` waived, `0` attested, `0` bound).

## Next Phase (Wave 2E: External Controller API + Daemon Runtime + Live HTTP Parity)

1. **`mahoro-api`** (`hub/route/`): Complete `axum` External Controller REST + WebSocket API (`/` hello, `/version`, `/configs` GET/PATCH/PUT, `/proxies`, `/proxies/:name`, `/proxies/:name/delay`, `/group`, `/rules`, `/rules/disable`, `/connections` GET/WS/DELETE, `/traffic` WS, `/memory` WS, `/logs` WS, `/dns/query`, `/cache/fakeip/flush`, `/cache/dns/flush`, `/storage/:key` GET/PUT/DELETE, Bearer secret auth + CORS).
2. **`mahoro-cli`** (`hub/executor/` + `hub/` + `main.go`): Full standalone daemon startup (`-d`, `-f`, `-ext-ctl`, `-secret`, `-t`, `-v`, `age`, `generate`, `convert-ruleset`), spawning `MixedListener`/`HttpListener`/`SocksListener` + `ExternalController` + 1-second `stats.tick()` background loop!
3. **HTTP API Parity Verification**: Record live External Controller HTTP cases against `reference/mihomo` and verify Mahoro's `mahoro-api` responses match the exact JSON contract!
- **Commit Rule**: Commit atomically after every completed step.
