# Mahoro Port Handoff (Phase 2 / Wave 2C Complete)

## Where the Port Stands

- **Completed**: **Phase 0** + **Phase 1 Batch 1–3** + **Phase 2 / Wave 2A–2C** — **46 / 187 units done** (+ `rules/provider/` MRSv1 & `dns/` UDP/TCP/DoT/DoH/Hosts/FakeIP/Policy/Cache):
  - `mahoro-common`: `murmur3` (gate 109/109), `constant/*`, `common/yaml`, `common/structure`
  - `mahoro-crypto`: `component/age` (X25519 + ML-KEM-768 PQ, wired), `component/generator` (wired)
  - `mahoro-rules`: `wildcard` (gate 272/272), `cidr`, `trie`, `mrs`, `strmatcher`, `geodata/*`, `mmdb`, `rules/*` (21 rule types + logic rules)
  - `mahoro-net`: `sockopt`, `keepalive`, `dialer` (`tcp-concurrent`), `auth`, `nat`, `sniffer` (TLS/HTTP/QUIC v1 & v2 Initial)
  - `mahoro-core`: `config` (65-key YAML + `-t` wired), `cache` (pure-Rust `redb` 6 tables), `stats` (`ConnectionManager` + `/connections`/`/traffic`/`/memory` JSON)
  - `mahoro-dns`: `hosts`, `fakeip` (v4/v6 CIDR + LRU + filter), `resolver` (UDP/TCP/DoT/DoH + `nameserver-policy` + bootstrap + TTL cache)
  - `mahoro-tls`: `ca` (`webpki-roots` + custom PEM/DER CA + SHA-256 fingerprint pin), `client` (`rustls` + ALPN/SNI/mTLS), `ech` (`ParseECHConfigList`)
  - `mahoro-transport`: `socks4`, `socks5` (TCP + UDP codec), `ws` (RFC 6455 `WsStream` + early-data + HTTPUpgrade), `shadowsocks` (AEAD + SS-2022 BLAKE3 stream & UDP), `trojan` (SHA-224 TCP + UDP), `vless` (v0 1-RTT stream + Addons + UDP), `vmess` (AEAD nested HMAC-SHA256 KDF + AuthID + AES-128-GCM/ChaCha20/None)
- **Workspace Health**: `cargo fmt --check`, `cargo clippy --workspace --all-targets -- -D warnings`, `cargo test --workspace` (**59/59** passing) all green with 0 warnings.
- **Whole-App Replay**: **20/20** CLI cases passing against `rust/app` Front Door ([replay-report.md](app-cases/replay-report.md)), fallback **35.0% (7/20)**.
- **Obligations Standing (`rust-anything obligations . --check`)**: `22` blockers (`16` root CLI flags + `6` unattested Go detector families; `0` waived, `0` attested, `0` bound).

## Next Phase (Wave 2D–2E: Full MVP Proxy Kernel + External Controller API)

1. **Wave 2D (`mahoro-outbound` + `mahoro-inbound` + `mahoro-core::tunnel`)**:
   - `adapter/` & `adapter/outbound/`: `ProxyAdapter` trait (`dial_tcp`, `dial_udp`, `delay_test`), `Direct`, `Reject`, `RejectDrop`, `Pass`, `Http`, `Socks5`, `Shadowsocks`, `Trojan`, `Vless`, `Vmess`
   - `adapter/outboundgroup/`: `Selector` (persisted via `CacheStore`), `URLTest`, `Fallback`, `LoadBalance` (consistent hashing / round-robin)
   - `listener/http/`, `listener/socks/`, `listener/mixed/` + `tunnel/` rule-routing engine (Rule/Global/Direct modes, SNI sniffing, FakeIP lookback, bidirectional relay + `ConnectionManager` stats tracking)
2. **Wave 2E (`mahoro-api` + `hub/route/` + `mahoro-cli` runtime)**:
   - `axum` External Controller REST + WebSocket API (`/version`, `/configs`, `/proxies`, `/proxies/:name`, `/proxies/:name/delay`, `/group`, `/rules`, `/connections`, `/traffic`, `/logs`, `/memory`, `/dns/query`, `/cache/fakeip/flush`, `/cache/dns/flush`, `/storage/:key`, `/providers/*`)
   - Record HTTP API parity cases against `reference/mihomo` via `rust-anything app record` and verify end-to-end replay!
- **Commit Rule**: Commit atomically after every completed step.
