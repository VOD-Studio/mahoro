# Heavy VPN Protocols Research (`wireguard`/`amneziawg`, `easytier`, `openvpn`, `tailscale`, `zerotier`)

> **Scope & Baseline**: Primary-source research against `reference/mihomo/` (locked to `Meta` commit `0455d0d28c4526937380505153e65a843d8612e8`, `rust/DECISIONS.md:32`), Mahoro's Cargo workspace (`Cargo.toml:1-45`, `license = "GPL-3.0-only"`, `unsafe_code = "deny"`), ADR-008 (`smoltcp` userspace IP stack, `rust/DECISIONS.md:47-51`), and ADR-010 (per-protocol optional Cargo features, `rust/DECISIONS.md:59-63`). Every external claim cites upstream repositories/specs directly.

---

## Executive Summary Matrix

| Protocol (`type:`) | mihomo Build Tags & Go Engine | ADR-010 Cargo Feature | Recommended Rust Path | Upstream License → `GPL-3.0-only` | Primary Blocker / Trap |
|---|---|---|---|---|---|
| `wireguard` (+ `amnezia-wg-option`) | Always on (`adapter/parser.go:100-106`); `wireguard-go` + `amneziawg-go` (`device_v1` & `device` v3) + `mipstack`/`gvisor` | `proto-wireguard` (+ optional `amneziawg` sub-logic) | `gotatun` (MPL-2.0) or `boringtun` (BSD-3-Clause) packet layer + custom AmneziaWG v1/v1.5/v2/v3 wire framing + shared `smoltcp` L3 stack | **Compatible**: `gotatun` MPL-2.0 (pre-2026-03-05 BSD-3-Clause); `boringtun` BSD-3-Clause | No upstream crate supports AmneziaWG v3 (`header-protection-key`, `s1–s4 >= 12`, `i1–i5`, `random-trailers`, `disable-cookies`); `reserved` 3-byte header mutates WG wire bytes when non-AWG |
| `easytier` | `!no_easytier` (`adapter/outbound/easytier.go:1`); `easytier-go` running `easytier_core.wasm` via `wazero` (`go.mod:9,120`) | `proto-easytier` | Native Rust `easytier` crate (`NetworkInstance` + `no_tun = true`, zero WASM overhead) | **Compatible**: `LGPL-3.0` (`EasyTier/EasyTier` `LICENSE`) | Custom socket/dialer injection (`dialer-proxy`, `routing-mark`, `interface-name`) & heavy git/platform deps (`tun`/`windivert`) when embedding natively; overlay is **IPv4-only** |
| `openvpn` | Always on (`adapter/parser.go:198-204`); pure-Go `transport/openvpn` (~3.5k LOC) + `rasky/go-lzo` + `mipstack`/`gvisor` | `proto-openvpn` | Direct pure-Rust port of `transport/openvpn` + `rustls` (or `utls-boring` for legacy TLS) + `lzokay` (MIT) + `smoltcp` | **Compatible**: pure-Rust clean port + `lzokay` (MIT); **avoid** C `minilzo`/`lzo2` (GPL-2.0-only risk) | **No LZ4 in mihomo** (LZO1X only: decompress `0x66`, send uncompressed `0xFA`); `rustls` lacks TLS 1.2 renegotiation & rejects raw CA-only verification without custom `ServerCertVerifier`; `P_DATA_V1` vs `P_DATA_V2` AEAD AD mismatch |
| `tailscale` | `with_gvisor && !no_tailscale` (`adapter/outbound/tailscale.go:1`); `metacubex/tailscale` (`tsnet.Server`) | `proto-tailscale` | Track/embed `tailscale/tailscale-rs` (`tailscale` crate, pre-1.0) or clean pure-Rust `ts2021` + DERP + DISCO + `gotatun` + `smoltcp` | **Compatible**: `tailscale` & `tailscale-rs` are `BSD-3-Clause` | `tailscale-rs` is experimental (`TS_RS_EXPERIMENT`) and lacks `tsnet` custom `SystemDialer`/`SystemPacketListener`/`LookupHook` hooks needed for `dialer-proxy` & Android `anet` |
| `zerotier` | `!no_zerotier` (`adapter/outbound/zerotier.go:1`); pure-Go `metacubex/zerotier-go` (`MPL-2.0`) + `mipstack`/`gvisor` | `proto-zerotier` | Clean pure-Rust port of `metacubex/zerotier-go` VL1/VL2 + `iplink` + `smoltcp` (referencing `zerotier-go` MPL-2.0, **never** C++ `ZeroTierOne`) | **TRAP**: `ZeroTierOne`/`libzt` is **BUSL-1.1 (INCOMPATIBLE with GPL-3.0)**; `metacubex/zerotier-go` is **MPL-2.0 (Compatible)** | Full VL1/VL2 engine (Ed25519/Curve25519, Salsa20/12-Poly1305 & AES-GMAC-SIV, LZ4 VL1 compression, Planet/Moon roots, TCP fallback relay, flow rules, ARP/NDP `iplink`) has no production Rust crate |

All 5 outbounds embed `BasicOption` (`tfo`, `mptcp`, `interface-name`, `routing-mark`, `ip-version`, `dialer-proxy`; `reference/mihomo/adapter/outbound/base.go:193-207`) and return `IsL3Protocol() == true` (`wireguard.go:885-887`, `easytier.go:513-515`, `openvpn.go:232-234`, `tailscale.go:463-465`, `zerotier.go:1337-1339`).

---

## 1. WireGuard & AmneziaWG (`proto-wireguard`)

### 1.1 mihomo YAML Config Surface & Behavior
- **Adapter registration**: `type: wireguard` (`reference/mihomo/adapter/parser.go:100-106`, `constant/adapters.go:44,217-218`), no build-tag gate.
- **`WireGuardOption` (`reference/mihomo/adapter/outbound/wireguard.go:72-103`)**:
  - Core: `name`, `ip` (auto `/32` if no CIDR, `wireguard.go:328-337`), `ipv6` (auto `/128`, `wireguard.go:338-347`), `private-key` (base64→hex, `wireguard.go:399-405`), `workers`, `mtu` (default `1408`, `wireguard.go:457-459`), `udp`, `persistent-keepalive`.
  - Single-peer inline (`WireGuardPeerOption`, `wireguard.go:96-103`): `server`, `port`, `public-key`, `pre-shared-key`, `reserved` (3-byte array `[3]uint8`, `wireguard.go:370-376`), `allowed-ips`. When `peers` is empty, `allowed_ip` defaults to `0.0.0.0/0` and/or `::/0` matching configured `localPrefixes` (`wireguard.go:783-796`).
  - Multi-peer (`peers`, `wireguard.go:88,407-433`): requires non-empty `allowed-ips` per peer (`wireguard.go:424-426`); per-peer `reserved` bound per endpoint (`wireguard.go:743-747`). When `len(peers) < 2`, `isConnect = true` (`wireguard.go:377-385`).
  - Userspace IP stack (`ip-stack`, `wireguard.go:84,146-226`): `mode` (`auto`→`mips`, `mips`, `gvisor` requiring `with_gvisor`), `congestion-controller` (`cubic`, `reno`, `bbr`, `bbr3`). Default `mipstack` sets TCP keepalive `15s/15s/9` (`wireguard.go:212-215`).
  - DNS & dynamic endpoint refresh: `remote-dns-resolve` + `dns` (constructs tunnel-scoped resolver bound to `ProxyAdapter = outbound`, `wireguard.go:481-493`), `refresh-server-ip-interval` (periodic DNS re-resolve → UAPI `update_only=true`, `wireguard.go:93,609-626,739-741`).
- **`AmneziaWGOption` (`reference/mihomo/adapter/outbound/wireguard.go:105-144,567-575,632-720`)**:
  - `version`: `3` selects `metacubex/amneziawg-go/device` (v3); any other value selects `device_v1` (`wireguard.go:27-28,568-572`). Disables `reserved` parsing (`bind.SetParseReserved(false)`, `wireguard.go:469-471`).
  - v1/v1.5/v2 obfuscation: `jc`, `jmin`, `jmax` (junk packet count/min/max before handshake), `s1`, `s2` (init/response padding), `s3`, `s4` (v1.5+ cookie/transport padding), `h1`–`h4` (uint32 or range strings in v2+ overriding WireGuard message types 1–4), `i1`–`i5` (v1.5+ CPS decoy packet templates), v1.5-only `j1`–`j3` & `itime`.
  - v3/v3.1-only (`wireguard.go:134-143,450-456,693-719`): `header-protection-key` (base64→hex), `content-padding-addition`, `rekey-after-time`, `rekey-timeout`, `reject-after-time`, `keepalive-timeout`, `max-handshake-attempts`, `random-trailers` (`=1`), `disable-cookies` (`=1`).

### 1.2 Rust Implementation Path (`proto-wireguard`)
- **Primary crate**: **`gotatun`** (<https://github.com/mullvad/gotatun>, <https://docs.rs/gotatun>) — Mullvad's actively maintained fork of Cloudflare's `boringtun` (<https://github.com/cloudflare/boringtun>) with zero-copy packet buffers, safe multi-threading, and cross-platform support (Linux/macOS/Windows/Android/iOS). Fallback: `boringtun` (`Tunn` stateless Noise_IKpsk2 engine on crates.io).
- **AmneziaWG support**: Neither `gotatun` nor upstream `boringtun` implements AmneziaWG. `Wiresock-Foundation/wiresock-boringtun` (<https://github.com/Wiresock-Foundation/wiresock-boringtun>, BSD-3-Clause) adds AmneziaWG v1/v1.5/v2 (`S1–S4`, `H1–H4`, `Jc/Jmin/Jmax`, protocol imitation), but **does not cover AmneziaWG v3** (`header-protection-key`, `content-padding-addition`, `random-trailers`, `disable-cookies`). Best path under ADR-010: use `gotatun` (or `boringtun`'s `noise::Tunn`) for standard WireGuard Noise_IKpsk2 + a Mahoro-owned wire-codec/bind layer implementing `reserved` 3-byte rewrite and AmneziaWG v1/v1.5/v2/v3 transforms against `metacubex/amneziawg-go` (<https://github.com/metacubex/amneziawg-go>, `go.mod:15`), bridged into ADR-008's shared `smoltcp` L3 stack (`crates/mahoro-tun`).

### 1.3 License Compatibility & Semantic/Cross-Platform Traps
- **Licenses**: `gotatun` is **MPL-2.0** (pre-2026-03-05 BoringTun code is **BSD-3-Clause**; <https://github.com/mullvad/gotatun>). `boringtun` and `wiresock-boringtun` are **BSD-3-Clause**. All are **compatible with `GPL-3.0-only`** (<https://www.gnu.org/licenses/license-list.html#MPL-2.0>).
- **Traps**:
  1. **AmneziaWG v3 `s1–s4 >= 12` invariant**: When `header-protection-key` is set, `amneziawg-go` uses the padding prefix as a 12-byte header-cipher nonce and rejects configs with any `s1..s4 < 12` (`-EINVAL`; <https://github.com/metacubex/amneziawg-go>). Must replicate exact validation (and v1.5 vs v3 mutual exclusion, `wireguard.go:134`).
  2. **Lazy init & DNS retry semantics**: `init0()` intentionally does **not** latch `initErr` when endpoint DNS resolution fails so subsequent dials retry (`wireguard.go:536-541`), whereas stack/UAPI errors permanently latch `initErr` (`wireguard.go:548-595`).
  3. **`reserved` vs `amnezia-wg-option`**: Cloudflare WARP `reserved` overwrites bytes `[1..4]` of WG packets; must be disabled when `amnezia-wg-option` is active (`wireguard.go:469-471`).
  4. **Workspace `unsafe_code = "deny"`**: Keep `gotatun`/`boringtun` as external crates (Cargo lints apply only to workspace crates); avoid raw OS TUN devices—always feed packets via in-memory `smoltcp` channel so Windows/Android/macOS/musl all work without privileges.

---

## 2. EasyTier (`proto-easytier`)

### 2.1 mihomo YAML Config Surface & Behavior
- **Adapter registration**: `type: easytier` (`reference/mihomo/adapter/parser.go:219-225`, `constant/adapters.go:56,241-242`), gated by `//go:build !no_easytier` (`adapter/outbound/easytier.go:1`, stub `easytier_stub.go:1-48`, feature tag `constant/features/tags.go:19-21`).
- **`EasyTierOption` (`reference/mihomo/adapter/outbound/easytier.go:56-89`) & TOML Bridge (`component/easytier/toml.go:18-312`)**:
  - Required: `name`, `network-name` (`toml.go:70-72`), plus at least one of `peers` or non-empty `listeners` (implicit `public.easytier.top` is explicitly rejected, `toml.go:76-78`).
  - Identity & addressing: `network-secret`, `hostname`, `ipv4`, `dhcp` (forced `true` in TOML when `ipv4` is empty, `toml.go:184-186`), `instance-name` (defaults to `name`, `easytier.go:92-95`), `state-dir` (defaults to `<home>/easytier/<name>`, persists `instance_id` file with `0600`, `easytier.go:28-29,135-142,611-625`).
  - Mesh & routing: `peers` (URI query param `peer-public-key`/`peer_public_key` is extracted and stripped into `[[peer]]` table `peer_public_key`, `toml.go:103-144,215-221`), `listeners`, `no-listener` (cannot combine with `listeners`; `no-listener: false` with empty `listeners` defaults to `tcp://0.0.0.0:11010`, `toml.go:10,55-66,73-75`), `mapped-listeners`, `exit-nodes`, `proxy-networks` (`[[proxy_network]] cidr`), `udp`.
  - `[flags]` (`toml.go:227-260`): **always forced** `no_tun = true` and `bind_device = false` (`toml.go:228-229,252-312`); optional `accept-dns`, `enable-exit-node`, `enable-encryption`, `encryption-algorithm`, `private-mode`, `latency-first`, `disable-p2p`, `enable-kcp-proxy`, `disable-kcp-input`, `enable-quic-proxy`, `disable-quic-input`, `mtu`, `tld-dns-zone` (default `"et.net."`, `overlay.go:11`).
  - `[secure_mode]` (`toml.go:82-87,146-167,204-213`): `secure-mode`, `local-private-key`, `local-public-key` (requires `local-private-key`; auto-enabled if any local or peer key is present unless `secure-mode: false`, which errors).
- **Runtime architecture in mihomo**:
  - Calls `github.com/easytier/easytier/easytier-go` (`easytier.go:23`, `go.mod:9`), which executes `easytier_core.wasm` inside `metacubex/wazero` (`go.mod:120`).
  - Injects platform bridge `easytier.Services(e.dialer)` (`component/easytier/platform.go:19-25`): `SocketFactory` (`ConnectTCP` rejecting `FakeTCP`, `BindUDP`, `ListenTCP` rejecting `NetNS` and external listeners over `dialer-proxy` while allowing host-local ProxyNAT/hole-punch binds, `platform.go:33-82`), `DNSResolver` (`LookupIP`/`LookupTXT`/`LookupSRV` via `ProxyServerHostResolver`, `platform.go:128-195`), `ConnectorEnvironment.LocalAddrForRemote` (`platform.go:198-218`).
  - Drains raw host packets via `drainHostPackets` so EasyTier's internal netstack handles `instance.Dial("tcp4", ...)` and `instance.ListenPacket("udp4", ":0")` (`easytier.go:322-331,461,482`).
  - Registers `easytier://<proxy-name>` (config shorthand `et://` or `easytier://`, `config/config.go:1257-1259`, `dns/easytier.go:29-65`) serving `A` and `PTR` records from `ShowNodeInfo` + `ListRoute` against `tld-dns-zone` (`easytier.go:377-414,553-609`, `component/easytier/overlay.go:34-138`).
  - Supervised restart loop with exponential backoff `1s..30s` (`easytier.go:31-32,220-282`).

### 2.2 Rust Implementation Path (`proto-easytier`)
- **Primary crate**: Upstream **`easytier`** Rust workspace (<https://github.com/EasyTier/EasyTier>, <https://crates.io/crates/easytier>) — EasyTier itself is written in Rust (`tokio` + `smoltcp` netstack).
- **Embedding design**:
  - Eliminate `wazero`/WASM entirely: embed `easytier::launcher::NetworkInstance` with `TomlConfigLoader` fed by a direct Rust port of `component/easytier/toml.go` (`no_tun = true`, `bind_device = false`), plus `component/easytier/overlay.go` for `easytier://` DNS (`A`/`PTR` + MagicDNS zone matching).
  - Use EasyTier's in-process `no_tun` netstack (`smoltcp`) or raw-packet channel for TCP/UDP dialing (`DialContext` / `ListenPacketContext`), and replicate the `1s..30s` supervision loop and `instance_id` persistence.

### 2.3 License Compatibility & Semantic/Cross-Platform Traps
- **License**: `EasyTier/EasyTier` root `LICENSE` is **LGPL-3.0** (<https://github.com/EasyTier/EasyTier>; note historical website/mirror references to Apache-2.0 are outdated). **LGPL-3.0 is fully compatible with `GPL-3.0-only`** (<https://www.gnu.org/licenses/license-list.html#LGPLv3>).
- **Traps**:
  1. **Overlay IPv4-only**: mihomo explicitly rejects IPv6 overlay dials (`"easytier: overlay dial supports IPv4 only"`, `easytier.go:419-421,501-503`) and only resolves IPv4 A/PTR records (`easytier.go:579-608`).
  2. **Platform dialer injection gap**: `easytier-go` relied on WASI/host callbacks (`platform.Services`) to route underlay sockets through mihomo's `dialer-proxy` / `routing-mark` / `interface-name` (`platform.go:27-73`). Upstream native `easytier` Rust crate binds OS sockets directly unless compiled with its platform/socket abstraction traits; wiring `dialer-proxy` may require an upstream-compatible socket-factory hook or keeping `easytier`'s platform abstraction enabled.
  3. **Transitive dependency weight & cross-compilation**: Upstream `easytier/Cargo.toml` pulls `tonic`/`prost`, `quinn`, `kcp`, `tun`, and Windows `windivert` (<https://github.com/EasyTier/EasyTier>). Under `proto-easytier`, disable default OS TUN/WinDivert features (`no_tun` only) and isolate behind ADR-010's optional feature so musl/OpenWrt/Android builds stay clean and avoid WASM iOS `mmap`/JIT OOM spikes.

---

## 3. OpenVPN (`proto-openvpn`)

### 3.1 mihomo YAML Config Surface & Behavior
- **Adapter registration**: `type: openvpn` (`reference/mihomo/adapter/parser.go:198-204`, `constant/adapters.go:53,235-236`), no build-tag gate. Note `BaseOption.UDP` is hardcoded `true` regardless of YAML `udp` (`adapter/outbound/openvpn.go:135`).
- **`OpenVPNOption` (`reference/mihomo/adapter/outbound/openvpn.go:40-73`) & `ClientConfig` (`transport/openvpn/config.go:15-356`)**:
  - Endpoint & transport: `name`, `server`, `port`, `proto` (`udp`/`udp4` default, `tcp`/`tcp-client`/`tcp4`/`tcp4-client`, `config.go:183-194`; TCP uses 2-byte big-endian length framing, `packetio.go:95-126`), `dev` (**only `tun` supported**, default `tun`, `config.go:233-236,276-278`), `mtu` (default `1500`, `openvpn.go:333-336`), `ip-stack` (shared `IPStackOption`: `auto`/`mips`/`gvisor`, `openvpn.go:69,96-99,337`).
  - Data ciphers & negotiation (`config.go:19-26,74-177,282-284`): `cipher` (default `AES-128-GCM`; aliases `AES-CBC`→`AES-128-CBC`), `data-ciphers` (NCP list sent via `IV_CIPHERS`), `data-ciphers-fallback`. Supported set: `AES-128-GCM`, `AES-192-GCM`, `AES-256-GCM`, `AES-128-CBC`, `AES-192-CBC`, `AES-256-CBC`, `CHACHA20-POLY1305`.
  - Auth digests (`config.go:27-31,207-216,285-287`): `auth` (`MD5`, `SHA1`/`SHA-1`, `SHA256` default, `SHA384`, `SHA512`) — used for CBC data-channel HMAC (`data.go:120-144,180-195`) and `tls-auth` HMAC (`tlsauth.go:26-41`).
  - Compression (`config.go:33,218-225`, `lzo.go:1-52`, `client.go:691-697,825-827`): `comp-lzo` (`yes` or `adaptive`→`yes`). **No LZ4 support exists in mihomo** (`transport/openvpn/` has zero LZ4 code). On RX, `0xFA` strips header and `0x66` decompresses LZO1X via `rasky/go-lzo` (`lzo.go:10-43`); on TX, always prepends `0xFA` uncompressed (`lzo.go:45-52`).
  - Auth & control protection (`config.go:244-322`, `tlsauth.go`, `tlscrypt.go`, `tlscrypt_v2.go`): inline PEM `ca` (required), optional mTLS `cert` + `key`, or `username` + `password` (`auth-user-pass`; at least one of cert+key or username required, `config.go:309-322`). Mutually exclusive control wrappers: `tls-auth` (+ `key-direction` `"0"`/`"1"`/`""`, 256-byte static hex key), `tls-crypt` (AES-256-CTR + HMAC-SHA256, 256-byte static hex key), `tls-crypt-v2` (client PEM `"OpenVPN tls-crypt-v2 client key"`, 256-byte key + wrapped client key appended to `P_CONTROL_HARD_RESET_CLIENT_V3`, `tlscrypt_v2.go:9-59`, `control.go:191-198`).
  - Session, rekey, keepalive & DNS: `peer-info` (`IV_VER`, `IV_PROTO=22` advertising `DATA_V2|REQUEST_PUSH|AUTH_PENDING`, `IV_CIPHERS`, `IV_LZO=1`, custom `UV_*`, `keymethod.go:269-312`), `ping` (16-byte `PING_STRING` keepalive, `data.go:33-42`, `openvpn.go:454-476`), `ping-restart` (`openvpn.go:478-499`), `tran-window` (default `3600s` lame-duck retiring epoch window, `openvpn.go:64,75-86`, `client.go:32`), `handshake-timeout` (`openvpn.go:65,285-311`), `remote-dns-resolve` + `dns` (`openvpn.go:71-72,146-152,350-359`).
  - Control/data protocol details: reliable UDP ACK + 64-slot anti-replay + 15s time-backtrack (`control.go:69-158`), `PriorityWriteGate` favoring control over data (`mux.go:295-379`), OpenVPN PRF (TLS 1.0 MD5⊕SHA1, `keymethod.go:211-249,348-385`), `PUSH_REPLY` parsing (`ifconfig` netmask or SoftEther p2p `/32`, `ifconfig-ipv6`, `route`, `route-ipv6`, `dhcp-option DNS`, `peer-id`, `redirect-gateway`, `block-ipv6`, `data-ciphers`/`ncp-ciphers`, `cipher`, `auth-token`, `auth-token-user`, `push-continuation` 0/1/2, `AUTH_PENDING,timeout N`, `push.go:57-237`), server-initiated `P_CONTROL_SOFT_RESET_V1` key-ID rotation `0→1..7→1` (`control.go:200-209`, `client.go:877-947`), and packet-ID wrap ceiling `0xFF000000` (`data.go:358-374`).

### 3.2 Rust Implementation Path (`proto-openvpn`)
- **Primary path**: **Clean pure-Rust port** of `reference/mihomo/transport/openvpn/` (~3.5k LOC) directly into `crates/mahoro-transport` (or `crates/mahoro-outbound`) + ADR-008's `smoltcp` stack. Existing crates.io packages like `corevpn-protocol` (MIT OR Apache-2.0, <https://crates.io/crates/corevpn-protocol>) are experimental and do not match mihomo's exact `tls-crypt-v2`, `AUTH_PENDING`, `push-continuation`, SoftEther `P_DATA_V1`, and `tran-window` semantics.
- **Building blocks**:
  - Wire spec references: OpenVPN official protocol overview (<https://github.com/OpenVPN/openvpn/blob/master/doc/doxygen/doc_protocol_overview.h>) and `tls-crypt-v2` spec (<https://github.com/OpenVPN/openvpn/blob/master/doc/tls-crypt-v2.txt>).
  - Crypto: RustCrypto (`aes-gcm`, `chacha20poly1305`, `aes`, `cbc`, `ctr`, `hmac`, `md-5`, `sha1`, `sha2` — all MIT/Apache-2.0, zero unsafe in Mahoro).
  - LZO1X decompression: **`lzokay`** (<https://crates.io/crates/lzokay>, pure Rust, MIT) — only `decompress` is needed since TX sends `0xFA` uncompressed (`lzo.go:47-52`).
  - Control TLS: `rustls` (over in-memory `ControlConn` implementing `AsyncRead`/`AsyncWrite`) with a custom `ServerCertVerifier`.

### 3.3 License Compatibility & Semantic/Cross-Platform Traps
- **Licenses**: Clean port of mihomo's GPL-3.0 code + MIT/Apache-2.0 RustCrypto + `lzokay` (MIT) = **fully compatible with `GPL-3.0-only`**. **Trap**: do NOT wrap C `liblzo2`/`minilzo` (GPL-2.0-or-later / C FFI burden).
- **Traps**:
  1. **TLS CA-only verification without hostname (`rustls`)**: OpenVPN certificates rarely match the IP/DNS endpoint; mihomo sets `InsecureSkipVerify: true` and runs a custom `VerifyConnection` checking CA chain + `ExtKeyUsageServerAuth` without hostname check (`client.go:1744-1770`). In `rustls`, this requires implementing `rustls::client::danger::ServerCertVerifier` (<https://docs.rs/rustls>).
  2. **TLS renegotiation**: mihomo sets `Renegotiation: tls.RenegotiateFreelyAsClient` (`client.go:1769`), yet server-initiated OpenVPN rekeys actually spawn a **brand-new** `tls.Client` per soft-reset key epoch (`client.go:238-266`) without sending `close_notify`. `rustls` explicitly does **not** support TLS 1.2 in-session renegotiation (<https://docs.rs/rustls>), which is fine for standard OpenVPN soft-reset epochs (new TLS session per key ID), but any server relying on TLS 1.2 renegotiation inside one epoch would fail unless `utls-boring` (ADR-007) is used.
  3. **`P_DATA_V1` vs `P_DATA_V2` AEAD Additional Data**: For `P_DATA_V2`, AD is `header(4B) || packetID(4B)`; for `P_DATA_V1` (e.g., SoftEther), AD is `packetID(4B)` **only** (`data.go:425-440`). Including the opcode byte breaks SoftEther interop.
  4. **AEAD wire layout**: OpenVPN puts `tag(16B)` **before** `ciphertext` (`header || packetID || tag || ciphertext`, `data.go:226-231,281-295`), opposite to RustCrypto's default `encrypt_in_place` trailing-tag layout—use `encrypt_in_place_detached` / `decrypt_in_place_detached`.
  5. **UDP `ENETUNREACH` startup vs steady state**: `PacketMux` treats `ENETUNREACH` as terminal before the first server packet is received, and as a recoverable drop afterward (`mux.go:199-216`).

---

## 4. Tailscale (`proto-tailscale`)

### 4.1 mihomo YAML Config Surface & Behavior
- **Adapter registration**: `type: tailscale` (`reference/mihomo/adapter/parser.go:205-211`, `constant/adapters.go:54,237-238`), gated by `//go:build with_gvisor && !no_tailscale` (`adapter/outbound/tailscale.go:1`, stub `tailscale_stub.go:1-28`, feature tag `constant/features/tags.go:13-15`).
- **`TailscaleOption` (`reference/mihomo/adapter/outbound/tailscale.go:54-67`)**:
  - `name`, `hostname`, `auth-key`, `control-url` (for Headscale / self-hosted control planes; `Addr` falls back to `"tailscale"`, `tailscale.go:126-129`), `state-dir` (default `"tailscale"` resolved under home dir with `IsSafePath`, `tailscale.go:118-124`), `ephemeral`, `udp`.
  - Routing prefs (`tailscale.go:64-66,272-347`): `accept-routes` (`ipn.MaskedPrefs.RouteAll`), `exit-node` (supports `auto:any` / location strings via `ParseAutoExitNodeString` immediately, or peer IP/hostname resolved via `LocalClient.Status` once IPN bus hits `ipn.Running`, `tailscale.go:245-250,288-312,323-347`), `exit-node-allow-lan-access`.
- **Runtime architecture in mihomo**:
  - Embeds `github.com/metacubex/tailscale/tsnet` (`tailscale.go:24-30,148-179`), which runs the full Tailscale client stack in userspace: `ts2021` Noise IK + HTTP/2 `/machine/map` control plane, DERP encrypted relays, DISCO NAT traversal/STUN, WireGuard data plane (`tailscale-wireguard-go`, `go.mod:119`), and gVisor netstack.
  - Hooks every underlay socket/DNS call into mihomo: `SystemDialer` (`outbound.dialer.DialContext`), `SystemPacketListener` (`outbound.dialer.ListenPacket`), `ExtraRootCAs` (`ca.GetCertPool()`), `LookupHook` (`resolver.ProxyServerHostResolver`), plus `envknob.SetNoLogsNoSupport()` and custom `IPNVersion` (`tailscale.go:69-74,154-172`).
  - Dialing: TCP via `netStack.DialContextTCPWithBind(ctx, src, dst)` with `TailscaleIPs()` v4/v6 bind (`tailscale.go:349-384`); UDP via `t.server.ListenPacket("udp", src:0)` (`tailscale.go:386-406`).
  - MagicDNS integration: registers `tailscale://<proxy-name>` (config shorthand `ts://` or `tailscale://`, `config/config.go:1251-1253`, `dns/tailscale.go:29-65`) forwarding DNS queries to `lc.QueryDNS(ctx, q.Name, qtypeName)` (`tailscale.go:180-182,419-455`).
  - Android SDK 30+ workaround: `init()` registers `netmon.RegisterInterfaceGetter` backed by `component/iface/anet` because Go's `net.Interfaces()` fails under Android SELinux (`tailscale.go:75-111`).

### 4.2 Rust Implementation Path (`proto-tailscale`)
- **Upstream pure-Rust option**: **`tailscale/tailscale-rs`** (`tailscale` crate on crates.io, <https://github.com/tailscale/tailscale-rs>, <https://crates.io/crates/tailscale>). Official Tailscale experimental Rust workspace (`edition = "2024"`, modular `ts_control`, `ts_dataplane`, `tsnet::Server`-like facade, `ts2021` Noise control plane, DERP relay, opt-in exit nodes via `Device::set_exit_node`, in-netstack `100.100.100.100:53` MagicDNS with split DNS & `ExtraRecords`, custom `control_url` for Headscale).
- **Fallback / long-term pure-Rust path**: If `tailscale-rs` remains pre-1.0 / unstable (`TS_RS_EXPERIMENT=this_is_unstable_software`) or lacks underlay dialer hooks by Phase 4, implement a scoped Tailscale client directly in Mahoro (`proto-tailscale`) combining:
  - `snow` (Noise_IK_25519_ChaChaPoly_BLAKE2s) + `h2` for `ts2021` (`/machine/register`, `/machine/map` netmap streaming) per `tailscale/tailscale` protocol (<https://github.com/tailscale/tailscale>),
  - DERP client (TLS + HTTP `Upgrade: DERP` + binary frame protocol) + optional DISCO/STUN UDP hole-punching,
  - `gotatun` (from `proto-wireguard`) for the WireGuard data plane + `smoltcp` (ADR-008) for L3 sockets,
  - In-memory MagicDNS responder serving `A`/`AAAA`/`PTR`/split-DNS from the received `MapResponse`.
- **Non-option**: Avoid Go-compiled `libtailscale` C-FFI (reintroduces Go runtime, breaks pure-Rust musl/Android/embedded goals in ADR-004).

### 4.3 License Compatibility & Semantic/Cross-Platform Traps
- **Licenses**: Both `tailscale/tailscale` (<https://github.com/tailscale/tailscale>) and `tailscale/tailscale-rs` (<https://github.com/tailscale/tailscale-rs>) are **BSD-3-Clause** — **fully compatible with `GPL-3.0-only`**.
- **Traps**:
  1. **`dialer-proxy` / `SystemDialer` hook**: mihomo routes Tailscale's control HTTPS, DERP TCP, and WireGuard/STUN UDP through `outbound.dialer` (`tailscale.go:154-165`), allowing Tailscale-over-proxy chaining. `tailscale-rs` does not yet guarantee full custom TCP/UDP dialer + DNS `LookupHook` injection; verify before adopting vs. custom `ts2021` client.
  2. **`tsnet.Server.Close()` ordering**: `Close()` must never race with or precede `Start()` (`tailscale.go:472-477`); preserve state-machine guard in Rust.
  3. **Exit-node async resolution**: Named exit nodes (non-`auto:*`) cannot be applied until the netmap arrives (`ipn.Running`, `tailscale.go:245-250,288-312`); `ensureStarted` unblocks on first non-`NoState` event (`tailscale.go:238-244`), so exit-node prefs may apply asynchronously after startup.
  4. **Android SDK 30+ interface enumeration**: Direct netlink `RTM_GETLINK` is blocked by SELinux on Android 11+; Rust's platform interface monitor must use Android-safe `getifaddrs`/Java bridge matching `component/iface/anet` (`tailscale.go:75-111`).

---

## 5. ZeroTier (`proto-zerotier`)

### 5.1 mihomo YAML Config Surface & Behavior
- **Adapter registration**: `type: zerotier` (`reference/mihomo/adapter/parser.go:212-218`, `constant/adapters.go:55,239-240`), gated by `//go:build !no_zerotier` (`adapter/outbound/zerotier.go:1`, stub `zerotier_stub.go:1-42`, feature tag `constant/features/tags.go:16-18`).
- **`ZeroTierOption` (`reference/mihomo/adapter/outbound/zerotier.go:108-140`)**:
  - Core: `name`, `network` (16-hex network ID, `zerotier.go:202`), `state-dir` (default `zerotier/<network>-<sha256(name)[:6]>`, `0700`, `zerotier.go:283-290,475`), `identity-secret` (optional pre-configured private identity validated via `ZT.ParseIdentity`, `zerotier.go:207-218`), `udp`, `ip-stack` (`auto`/`mips`/`gvisor`, `zerotier.go:116,259-262`).
  - Worlds (Planet & Moons): `planet` (file path checked by `IsSafePath`, parsed via `ZT.ParsePlanet`, `zerotier.go:225-240`); `orbit` list of `{world, seed}` (custom Moon roots; duplicate worlds rejected, applied via `node.Orbit`, `zerotier.go:127,132-135,241-253,562-566`).
  - Transport & MTU: `mtu` (`MinNetworkMTU..MaxNetworkMTU`, clamped with controller MTU via `effectiveMTU`, `zerotier.go:219-221,1042-1056`), `physical-mtu` (`zerotier.go:222-224`), `primary-port`, `secondary-port`, `tcp-fallback-mode`, `tcp-fallback-relay` (default `ZTTransport.DefaultTCPFallbackRelay`, `zerotier.go:254-265`), `SharedUDP: dialer-proxy == ""` (`zerotier.go:343`).
  - Protocol flags & diagnostics: `low-bandwidth`, `encrypted-hello`, `remote-trace-target` (10-hex node ID, `zerotier.go:266-272`), `remote-trace-level` (`<= TraceLevelInsane`, `zerotier.go:273-275`).
  - DNS (`zerotier.go:119-120,276-282,1058-1086`): `remote-dns-resolve` + `dns`; when `dns` is omitted, falls back to controller-pushed `config.DNSServers`, bound to `ProxyAdapter = z`.
- **Runtime architecture in mihomo**:
  - Uses pure-Go `github.com/metacubex/zerotier-go` (`zerotier.go:25-27`, `go.mod:52`, wire protocol v13, HELLO v4+; <https://github.com/metacubex/zerotier-go>): implements VL1 (40-bit cryptographic addressing, Ed25519/Curve25519 key agreement, Salsa20/12-Poly1305 & AES-GMAC-SIV, LZ4 packet compression, fragmentation, WHOIS/ECHO/RENDEZVOUS, path discovery, TCP fallback relay) and VL2 (virtual Ethernet frames, network config certificates, rules engine, multicast, active-bridge, bonding).
  - Bridges VL2 Ethernet frames ↔ L3 `ipStack` via `zerotier-go/iplink` (`ARP`/`NDP`/routing table/destination validation, `zerotier.go:533,988,1126,1195,1225`).
  - Strict two-lock concurrency hierarchy (`operationMu` → `stateMu`, `zerotier.go:63-80`), bounded inbound frame queue (`2048` frames, batch `64`, drop-log interval `10s`, `zerotier.go:35-39,508-526,1137-1205`), dynamic stack rebuild on managed-IP or MTU change (`zerotier.go:960-1031`), SSO `AuthenticationRequired` URL logging (`zerotier.go:738-749`), and automatic identity-collision recovery (rotates generated identity immediately; rate-limits configured `identity-secret` retry to `30s`, `zerotier.go:40-43,458-468,781-815`).

### 5.2 Rust Implementation Path (`proto-zerotier`)
- **Ecosystem audit**: No production-ready pure-Rust ZeroTier VL1+VL2 node crate exists on crates.io (`zerotier-central-api` and `zerotier-one-api` are HTTP control API clients only; `ManyTier` and `rust-zerotier-crypto` are incomplete community prototypes covering fragments of VL1).
- **Recommended path**: **Clean pure-Rust implementation** (ported from `metacubex/zerotier-go`'s MPL-2.0 clean-room Go engine, NOT from C++ `ZeroTierOne`):
  - **VL1**: 40-bit identity (Ed25519 + Curve25519 + Memory-hard PoW derivation), Salsa20/12-Poly1305 (`salsa20` + `poly1305`) and AES-GMAC-SIV (per ZeroTier 1.6+ spec, <https://github.com/zerotier/ZeroTierOne>), `lz4_flex` (MIT, pure Rust) for VL1 payload compression, UDP multi-port + TCP fallback relay framing, Planet/Moon world deserialization & signature verification, WHOIS/HELLO/ECHO/RENDEZVOUS/MULTICAST_LIKE.
  - **VL2 + L3 bridge**: NetworkConfig signature/capability/tag/flow-rule evaluator + Ethernet/ARP/NDP `iplink` translating VL2 L2 frames into L3 IP packets for ADR-008's `smoltcp` stack (`ValidateDestination` enforced on every TCP dial and UDP `WriteTo`, `zerotier.go:170-179,1225-1227,1301-1310`).

### 5.3 License Compatibility & Semantic/Cross-Platform Traps
- **CRITICAL LICENSE TRAP**:
  - Official **`zerotier/ZeroTierOne`** and **`libzt`** are licensed under **Business Source License 1.1 (BUSL-1.1)** (<https://github.com/zerotier/ZeroTierOne>), which is **non-free / source-available and INCOMPATIBLE with `GPL-3.0-only`**. Mahoro **MUST NOT** link `libzt`, bind `ZeroTierOne` C++ code, or copy code from `ZeroTierOne`.
  - **`metacubex/zerotier-go`** (<https://github.com/metacubex/zerotier-go>) is an independent pure-Go implementation under **MPL-2.0**, which **IS compatible with `GPL-3.0-only`** (MPL-2.0 Section 3.3, <https://www.gnu.org/licenses/license-list.html#MPL-2.0>). Porting from `metacubex/zerotier-go` (preserving MPL-2.0 notice where applicable) is legally clean.
- **Traps**:
  1. **ZeroTier uses Salsa20/12 (12 rounds, not standard 20-round Salsa20) and custom AES-GMAC-SIV**: Standard `aes-gcm-siv` (RFC 8452) differs from ZeroTier's AES-GMAC-SIV construction; verify test vectors directly against `metacubex/zerotier-go`.
  2. **Per-packet destination validation on UDP**: ZeroTier's `zeroTierPacketConn.WriteTo` re-validates that the destination is routed on the *same* `ipLink`/`tunDevice` generation (`zerotier.go:170-179,1301-1310`), failing closed if the controller rotates managed IPs/MTU mid-session.
  3. **Identity collision handling**: Must preserve both modes—auto-rotate on-disk identity when generated, vs. `30s` cooldown error when `identity-secret` was explicitly supplied (`zerotier.go:458-468,794-814`).
  4. **L2→L3 bridge**: Unlike WireGuard/OpenVPN (pure L3), ZeroTier VL2 is L2 Ethernet (`MTU` default `2800`), requiring synthetic ARP/NDP + multicast group subscription (`iplink`) before `smoltcp` can exchange IP packets.

---

## 6. Cross-Cutting Cargo Feature & Build-Tag Matrix (ADR-004 & ADR-010)

| Cargo Feature (`Cargo.toml`) | mihomo Equivalent | Default Profile | Embedded / `low-memory` Profile | Shared Infra Required |
|---|---|---|---|---|
| `proto-wireguard` | Always on | Enabled | Optional (lightweight) | `smoltcp` L3 stack (`mahoro-tun`) |
| `proto-openvpn` | Always on | Enabled | Optional (lightweight) | `smoltcp` L3 stack + `rustls` + `lzokay` |
| `proto-easytier` | `!no_easytier` | Enabled (full) | Disabled (`no_easytier`) | `easytier` native crate (`no_tun`), `easytier://` DNS registry |
| `proto-tailscale` | `with_gvisor && !no_tailscale` | Enabled (full) | Disabled (`no_tailscale`) | `smoltcp` + `gotatun` (or `tailscale-rs`), `tailscale://` DNS registry |
| `proto-zerotier` | `!no_zerotier` | Enabled (full) | Disabled (`no_zerotier`) | `smoltcp` L3 stack + `lz4_flex` + VL1/VL2/iplink |

- **Stub error compatibility**: When any feature is disabled at compile time, the config parser must still accept the YAML schema struct and return mihomo-compatible disabled errors (`easytier_stub.go:46-48`, `tailscale_stub.go:26-28`, `zerotier_stub.go:40-42`), and `-v` `Use tags:` must reflect `no_easytier` / `no_tailscale` / `no_zerotier` (`constant/features/tags.go:13-21`, ADR-006).
- **Shared `ip-stack` YAML option**: `wireguard`, `openvpn`, and `zerotier` all expose `ip-stack: { mode: auto|mips|gvisor, congestion-controller: cubic|reno|bbr|bbr3 }` (`wireguard.go:146-175`). Under ADR-008 (`rust/DECISIONS.md:47-51`), Mahoro should validate and accept all enum values while routing all modes onto its shared `smoltcp` userspace stack (logging a debug note if `congestion-controller` is advisory).
