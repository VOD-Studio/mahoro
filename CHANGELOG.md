# Changelog

## [v1.19.36](docs/releases/v1.19.36.md)

Sync compatibility baseline with Mihomo v1.19.36.

- Implement full Sudoku v2 (`tsudoku`) transport, outbound, inbound, and `sudoku-v2-keypair` / `sudoku-v2-user` CLI generators (including `tsumux`, native UDP QUIC, and `httpht` HTTP mask), and switch Sudoku v1 from `padding-min`/`padding-max` to `padding-rate`.
- Implement NaiveProxy (`type: naive`) inbound (HTTP/1.1, HTTP/2, HTTP/3 CONNECT, 8-frame padding negotiation, `preamble:0`, UoT v1/v2, mTLS, ECH, QUIC congestion control) and native Rust outbound (`https`, `http`, `quic`, custom PEM `ca`, ECH, `extra-headers`, `insecure-concurrency`, `idle-timeout`/`tunnel-timeout`, UoT v1/v2) gated by `proto-naive` / `no_naive`.
- Support `keep-fixed` in `/group/{name}/delay`, reject out-of-range integer ranges, retry `AF_INET6` for Linux dual-stack IPv4 process lookup, fall back to `KERN_PROCARGS2` on macOS, default omitted Mekya polling interval to 200ms, preserve Trojan WS host and decode padded legacy SS share links, and align UoT short framed UDP reads.
- Update Tailscale (`advertise-tags` and OAuth auth keys), SSH (`ssh-mldsa44-ed25519` composite keys), and Mieru v3.41.0 (`traffic-pattern`, mandatory user hint, UDP close). Document intentional omission of `mihomo yq` and the native Rust Naive outbound stack in ADR-017.

## [v1.19.35](docs/releases/v1.19.35.md)

Sync compatibility baseline with Mihomo v1.19.35.

- Support `dns.fake-ip-disable-mapping` to skip `redir-host` reverse mapping for upstream answers in `fake-ip` mode, fix the default `msftncsi` fake-ip filter typo, and forget in-flight DNS singleflight lookups on connection reset.
- Support optional `userkey` on Snell v6 outbounds, configurable HTTP/2 stream receive windows (`max-receive-buffer-per-stream`) on XHTTP, and WebSocket (`ws` / `ws-opts`), lazy CONNECT response stripping, and SMUX keepalive on GOST relay outbounds.
- Apply `ech-opts` in TUIC outbound dials, preserve outer ALPN for WSS with ECH, keep `X25519MLKEM768` in ShadowTLS v2 ClientHellos, and align uTLS randomization weights with Mihomo v1.19.35.
- Validate WebSocket upgrade headers and HTTP/2 hijackability before writing `101` on VLESS/VMess/Trojan inbounds, lowercase rule hosts across `DOMAIN-REGEX` and `GEOSITE`, stop caching zero-byte closed sniff attempts, ignore disappearing Linux `/proc` PIDs, ignore invalid TUN `dns-mode`, log Linux `resolvectl` failures, fix Hysteria2 URI userinfo decoding and IPv6 port hopping, reset Hysteria v1 UDP defraggers on `FragCount` changes, guard Apple DIRECT UDP source port collisions, and sync Mieru v3.40.0 empty UDP and early packet session open behavior.

## [v1.19.34](docs/releases/v1.19.34.md)

First stable Mahoro release for Linux, macOS and Windows. The version follows
the Mihomo v1.19.34 compatibility baseline.

- Ship one native CLI and daemon with separate application and compatibility banners.
- Package ten platform variants, including Linux musl and low-memory builds.
- Keep the installed Linux variant when the controller updates the core.
- Build all production crates from one Cargo workspace. Run CLI cases, recorded
  protocol vectors and interoperability tests against the production code.
