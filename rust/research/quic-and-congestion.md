# QUIC, Custom Congestion Control, ShadowQUIC & MASQUE Research

> **Scope & Baseline**: Primary-source research against `reference/mihomo/` (`Meta` commit `0455d0d28c4526937380505153e65a843d8612e8`, `rust/DECISIONS.md:32`), Mahoro's workspace (`Cargo.toml:23,28`, `GPL-3.0-only`, `unsafe_code = "deny"`), ADR-007 (`rustls` + optional `utls-boring`), and ADR-008 (`smoltcp` userspace IP stack). Every claim cites exact `reference/mihomo/` `file:line` or official upstream docs/repos (`quinn-rs/quinn`, `hyperium/h3`, `rustls/rustls`, `hysteria.network`, `spongebob888/shadowquic`).

---

## Executive Summary Matrix

| Protocol | mihomo Go Stack (`go.mod`) | CC Algorithms Used | Datagram / 0-RTT / Obfs | Recommended Rust Path | Primary Gap / Trap vs `metacubex/quic-go` |
|---|---|---|---|---|---|
| **Hysteria2** | `metacubex/sing-quic/hysteria2` + `metacubex/quic-go` (`go.mod:33,39`, `adapter/outbound/hysteria2.go:21-24`) | Brutal (negotiated via H3 `Hysteria-CC-RX`) or fallback `bbr` (`hysteria2.go:231-233`) | Raw RFC 9221 datagrams (`UdpMTU=1197`, `hysteria2.go:195-199`); Salamander/Gecko obfs (`hysteria2.go:149-163`); UDP port hopping (`hysteria2.go:237-265`); H3 auth (`POST /auth` → `233`) | `quinn` + `DynamicController` (Brutal/BBRv2) + `AsyncUdpSocket` obfs/hop wrapper + minimal H3 auth framing (or `h3-quinn` on client) | Dynamic post-auth CC swap; Quinn pacer hardcodes `1.25 * cwnd / srtt` (no CC pacing rate hook); server must demux H3 masquerade vs raw `0x401` bidi streams |
| **Hysteria1** | In-tree `transport/hysteria/` + `metacubex/quic-go` (`adapter/outbound/hysteria.go:18-28`) | Brutal `1.5x` (`transport/hysteria/congestion/brutal.go:64-70`) set after control stream `ServerHello` (`core/client.go:120-122`) | Raw datagrams + frag (`core/frag.go:3-65`); XPlus/WeChat-video/FakeTCP obfs (`transport/client.go:20-63`); UDP hop (`conns/udp/hop.go`) | `quinn` + `DynamicController` (Brutal v1) + `AsyncUdpSocket` (XPlus/WeChat/hop; FakeTCP via Linux raw socket if retained) | `ObfsUDPHopClientPacketConn` keeps `prevConn` + `currentConn` open simultaneously during hop (`hop.go:160-179`); GSO must be disabled (`max_transmit_segments() == 1`) |
| **TUIC v4/v5** | In-tree `transport/tuic/` + `metacubex/quic-go` (`adapter/outbound/tuic.go:14-18`) | `cubic`, `new_reno`, `bbr_meta_v1`, `bbr`/`bbr_meta_v2` + 3 BBR profiles + `cwnd` (`tuic/common/congestion.go:16-54`) | `native` (RFC 9221 datagram; v5 frag `MaxFragSize=1200-overhead-3`, `v5/frag.go:17`) or `quic` (uni-stream) or UoT (`tuic.go:87-105`); 0-RTT (`reduce-rtt`, `tuic.go:114`); v5 `ExportKeyingMaterial` (`v5/protocol.go:141-149`) | `quinn` + custom `BbrV2Controller` (with 3 profiles) + `quinn::Connection::export_keying_material` + `Connecting::into_0rtt` | `disable-sni: true` (`tuic.go:223-226`) fails `ServerName::try_from("")` in `quinn` unless dummy SNI + `rustls::ClientConfig::enable_sni = false`; `MaxDatagramFrameSize` not directly configurable |
| **ShadowQUIC** | In-tree `transport/shadowquic/` + `metacubex/jls-quic-go` + `metacubex/jls-tls` (`go.mod:27-28`, `adapter/outbound/shadowquic.go:16-17`) | Same 4 CCs + optional async Brutal upgrade via extension `0x6d69686f6d6f0001` (`shadowquic/client.go:56-91`, `extension_brutal.go:12`) | Datagrams (`2B id + payload`) or uni-streams (`packet.go:139-165`); 0-RTT (`zero-rtt`, `shadowquic.go:111-115`); QUIC v1 & **v2 (RFC 9369)** (`quic_version.go:28-38`); **JLS** TLS handshake camouflage | `quinn-jls` / `rustls-jls` (upstream ShadowQUIC is Rust!) or custom `quinn_proto::crypto::Session` + QUIC v2 patch (`quinn-rs/quinn#2740`) | **Two hard blockers in stock `quinn`/`rustls`**: (1) JLS mutates TLS `ClientHello`/`ServerHello` `Random` & server forwards failed Initials to upstream (`listener/shadowquic/server.go:116-120`); (2) stock `quinn` lacks QUIC v2 (`0x6b3343cf`) |
| **MASQUE** | In-tree `transport/masque/` + `metacubex/connect-ip-go` + `quic-go/http3` + `metacubex/http` (`go.mod:21,26,33`, `adapter/outbound/masque.go:25-30`) | Same 4 CCs via `common.SetCongestionController` (`masque.go:275`) | 3 modes: H3 `cf-connect-ip` (RFC 9484 + CF quirks) over H3 datagrams + `smoltcp` L3; `h3-l4proxy` (H3 `CONNECT` TCP-only); `h2` (`DATAGRAM` capsules type `0`, `client_h2.go:24,279-318`) | `quinn` (`cid_generator` 20B, `initial_mtu(1242)`) + custom minimal H3 Extended-CONNECT/Capsule/Datagram layer (or patched `h3`) + ADR-008 `smoltcp` | `h3` lacks arbitrary `AdditionalSettings` (`0x276: 1`), lacks `cf-connect-ip` in `h3::ext::Protocol`, and has no RFC 9297/9484 Capsule layer; `ConnectionIDLength: 20` requires custom `ConnectionIdGenerator` |

---

## 1. Custom Congestion Control: `quinn-proto::congestion::Controller` & `ControllerFactory`

### 1.1 mihomo's Congestion Control Surface
Mihomo exposes 5 congestion control modes across TUIC, Hysteria1/2, ShadowQUIC, and MASQUE:

1. **Shared TUIC/ShadowQUIC/MASQUE/Hysteria2-BBR dispatcher** (`reference/mihomo/transport/tuic/common/congestion.go:16-54`, mirrored via type adapter for `jls-quic-go` in `reference/mihomo/transport/shadowquic/congestion.go:16-47`):
   - `"cubic"` → `congestion.NewCubicSender(initialPacketSize, false)` (`transport/tuic/congestion/cubic_sender.go:62-72`, `initialCongestionWindow = 32` packets, `reno = false`, HyStart `HybridSlowStart`).
   - `"new_reno"` → `congestion.NewCubicSender(initialPacketSize, true)` (`cubic_sender.go:12,180-181`, `renoBeta = 0.7`).
   - `"bbr_meta_v1"` → `congestion.NewBBRSender(initialPacketSize, cwnd*1280, 10000*1280)` (`transport/tuic/congestion/bbr_sender.go:18-22`).
   - `"bbr"` / `"bbr_meta_v2"` → `congestionv2.NewBbrSender(initialPacketSize, cwnd, Profile(profile))` (`transport/tuic/congestion_v2/bbr_sender.go:301-352`), ported from Google QUICHE `bbr_sender.cc`, with 3 named profiles (`bbr_sender.go:93-148`):
     - `conservative`: `highGain=2.25`, `highCwndGain=1.75`, `cwndGainConst=1.75`, `numStartupRtts=2`, `drainToTarget=true`, `detectOvershooting=true`, `bytesLostMultiplier=1`, overestimate avoidance enabled.
     - `standard` (default): `highGain=2.885`, `highCwndGain=2.0`, `cwndGainConst=2.0`, `numStartupRtts=3`, `bytesLostMultiplier=2`.
     - `aggressive`: `highGain=3.0`, `highCwndGain=2.25`, `cwndGainConst=2.5`, `numStartupRtts=4`, `enableAckAggregationStartup=true`, `expireAckAggregationStartup=true`.
   - Default `cwnd = 32` packets when unset (`tuic/common/congestion.go:17-19`, `adapter/outbound/tuic.go:178-180`, `adapter/outbound/shadowquic.go:123-125`).

2. **Brutal Congestion Control** (two slight variants in mihomo):
   - **Hysteria1 Brutal** (`reference/mihomo/transport/hysteria/congestion/brutal.go:10-146`):
     - 5-second ring buffer (`pktInfoSlotCount = 5`, indexed by `unix_sec % 5`), `minSampleCount = 50`, `minAckRate = 0.8` (`brutal.go:13-15,87-127`).
     - `ackRate = clamp(ackCount / (ackCount + lossCount), 0.8, 1.0)` when `ackCount + lossCount >= 50`, else `1.0`.
     - Pacing rate = `bps / ackRate` (`brutal.go:42-44`, token-bucket `pacer.go:11-87`, `maxBurstPackets = 10`, `minPacingDelay = 1ms`).
     - CWND = `bps * max(LatestRTT, SmoothedRTT) * 1.5 / ackRate` (fallback `10240` bytes if RTT ≤ 0; `brutal.go:64-70`).
   - **Hysteria2 / ShadowQUIC Brutal** (`reference/mihomo/transport/tuic/congestion_v2/brutal.go:10-144`, used by `shadowquic/congestion.go:49-56`; identical algorithm used in `sing-quic/hysteria2`):
     - Same 5s sliding window, `minSampleCount = 50`, `minAckRate = 0.8`, `brutalInitialCongestionWindow = 10240`, pacing rate `bps / ackRate` (`brutal.go:11-16,42-44,91-144`).
     - CWND = `max(bps * SmoothedRTT * 2 / ackRate, maxDatagramSize)` (`brutal.go:64-77`; note `2x` factor and `SmoothedRTT()` vs Hysteria1's `1.5x` and `max(Latest, Smoothed)`).
   - Both rely on `metacubex/quic-go`'s `CongestionControlEx::OnCongestionEventEx(priorInFlight, eventTime, ackedPackets, lostPackets)` (`hysteria/congestion/brutal.go:18,87`, `congestion_v2/brutal.go:18,91`) for **exact per-packet ACK and loss counts**, plus controller-owned `TimeUntilSend` / `HasPacingBudget` pacing (`pacer.go:58-69`, `congestion_v2/pacer.go:60-76`).

3. **Post-handshake dynamic CC switching**:
   - Every QUIC protocol in mihomo calls `quicConn.SetCongestionControl(...)` **after** `Dial`/`Accept`: TUIC (`adapter/outbound/tuic.go:118`, `transport/tuic/server.go:52`), MASQUE (`adapter/outbound/masque.go:275`), Hysteria1 (after control stream `ServerHello`, `transport/hysteria/core/client.go:120-122`), Hysteria2 (after HTTP/3 `/auth` response header `Hysteria-CC-RX`, `adapter/outbound/hysteria2.go:231-233`, <https://v2.hysteria.network/docs/developers/Protocol/>), and ShadowQUIC (initial CC on connect, then async Brutal upgrade via private extension `0x6d69686f6d6f0001`, `transport/shadowquic/client.go:56-91`, `server.go:119-147`).

### 1.2 `quinn-proto::congestion::Controller` & `ControllerFactory` Mapping
From `quinn-proto` (<https://docs.rs/quinn-proto/latest/quinn_proto/congestion/trait.Controller.html>, <https://docs.rs/quinn-proto/latest/quinn_proto/congestion/trait.ControllerFactory.html>, <https://docs.rs/quinn-proto/0.11/quinn_proto/struct.TransportConfig.html#method.congestion_controller_factory>):

```rust
pub trait ControllerFactory: Send + Sync {
    fn build(self: Arc<Self>, now: Instant, current_mtu: u16) -> Box<dyn Controller>;
}

pub trait Controller: Send + Sync {
    // Provided hooks
    fn on_sent(&mut self, now: Instant, bytes: u64, last_packet_number: u64) {}
    fn on_ack(&mut self, now: Instant, sent: Instant, bytes: u64, app_limited: bool, rtt: &RttEstimator) {}
    fn on_end_acks(&mut self, now: Instant, in_flight: u64, app_limited: bool, largest_packet_num_acked: Option<u64>) {}
    fn metrics(&self) -> ControllerMetrics { ... }

    // Required hooks
    fn on_congestion_event(&mut self, now: Instant, sent: Instant, is_persistent_congestion: bool, lost_bytes: u64);
    fn on_mtu_update(&mut self, new_mtu: u16);
    fn window(&self) -> u64;
    fn initial_window(&self) -> u64;
    fn clone_box(&self) -> Box<dyn Controller>;
    fn into_any(self: Box<Self>) -> Box<dyn Any>;
}
```

- **Built-in factories** (`quinn_proto::congestion`): `CubicConfig` (default), `NewRenoConfig`, `BbrConfig` (explicitly marked **experimental** in docs; <https://github.com/quinn-rs/quinn/issues/1254>). `CubicConfig` and `NewRenoConfig` map directly to TUIC `"cubic"` and `"new_reno"` (configuring `initial_window(cwnd * initial_mtu)`).
- **TUIC/Hysteria2/ShadowQUIC/MASQUE BBR**: Stock `quinn_proto::congestion::Bbr` is experimental and lacks mihomo's `conservative`/`standard`/`aggressive` profiles (`bbr_sender.go:93-148`) and QUICHE BBRv1/v2 heuristics. Porting `transport/tuic/congestion_v2/bbr_sender.go` (+ `bandwidth_sampler.go`, `windowed_filter.go`) as a custom `Controller` is straightforward using `on_sent`, `on_ack`, `on_end_acks`, `on_congestion_event`, and `on_mtu_update`.
- **Dynamic post-handshake CC swapping pattern**: Since `quinn::Connection` has no `set_congestion_control()` method, install a `DynamicControllerFactory` into `TransportConfig::congestion_controller_factory(...)` holding a shared `Arc<Mutex<Option<ControllerSwitch>>>` (or `Arc<AtomicU64>` for Brutal target `bps` + mode enum). On the next `on_sent`/`on_ack`/`window` call after Hysteria1 `ServerHello`, Hysteria2 HTTP `233`, or ShadowQUIC Brutal extension completes, the wrapper swaps its inner `Box<dyn Controller>` (e.g., from `Cubic`/`Bbr` to `BrutalController(negotiated_bps)`), preserving current `mtu` and latest `rtt`.
- **Brutal over `quinn-proto::congestion::Controller` — two subtle mechanics**:
  1. **Pacing rate mismatch**: `quinn-proto`'s internal `Pacer` (`quinn-proto/src/connection/pacing.rs`, <https://github.com/quinn-rs/quinn/issues/2286>) refills tokens strictly as `new_tokens = window * 1.25 * (elapsed / smoothed_rtt)` — it does **not** read a controller-supplied pacing rate (`ControllerMetrics::pacing_rate` is observability-only).
     - Consequence for **Brutal**: If `BrutalController::window()` returns mihomo's `2.0 * bps * srtt / ack_rate`, Quinn's `1.25x` pacer will pace packets at **`2.5 * bps / ack_rate`** (2.5× overspeed) until in-flight hits CWND! Conversely, returning `window = (bps / ack_rate) * srtt / 1.25` makes Quinn's pacer transmit at exact target rate `bps / ack_rate`, at the cost of a smaller `0.8x` BDP cwnd (which can stall if ACKs are delayed).
     - Consequence for **BBR**: BBR's `STARTUP` (`2.885x`), `DRAIN` (`1/2.885x`), and `PROBE_BW` (`1.25x / 0.75x / 1.0x`) rely on independent pacing gain vs CWND gain (`bbr_sender.go:36-43,686-755`). Under stock `quinn-proto`, pacing gain is locked to `1.25 * cwnd / srtt`.
     - **Mitigation**: Either (a) keep stock `quinn-proto` and calibrate Brutal `window()` with a bounded multiplier (validating throughput/loss in benchmarks), or (b) maintain a small 1-method patch/PR to `quinn-proto` adding optional `fn pacing_rate(&self) -> Option<u64>` to `Controller` consumed by `Pacer::delay`.
  2. **Packet-count vs byte-count loss**: `Controller::on_ack` fires once per acked packet (`ack_count += 1`), whereas `Controller::on_congestion_event` fires once per loss-detection event with aggregated `lost_bytes: u64` (`0` for ECN; <https://docs.rs/quinn-proto/latest/quinn_proto/congestion/trait.Controller.html#tymethod.on_congestion_event>). Brutal in Rust must either estimate lost packets as `lost_bytes.div_ceil(current_mtu as u64)` (when `lost_bytes > 0`) or track byte-weighted ACK ratio `acked_bytes / (acked_bytes + lost_bytes)` over the 5-second ring buffer.

---

## 2. Datagrams, 0-RTT, UDP Obfuscation & MASQUE HTTP/3

### 2.1 QUIC Datagrams (RFC 9221)
- **mihomo usage**:
  - **Hysteria1**: `EnableDatagrams: true` (`adapter/outbound/hysteria.go:190`); `ReceiveDatagram` + custom `udpMessage` fragmentation (`core/client.go:126-153`, `core/frag.go:3-65`, `core/protocol.go:232-308`).
  - **Hysteria2**: `UdpMTU` defaults to `1200 - 3 = 1197` (`adapter/outbound/hysteria2.go:195-199`, `listener/sing_hysteria2/server.go:203-207`); raw QUIC datagrams (NOT HTTP/3 datagrams) with Hysteria2 UDP session/packet/fragment header (<https://v2.hysteria.network/docs/developers/Protocol/>).
  - **TUIC v4/v5**: `EnableDatagrams: true`, `MaxDatagramFrameSize` capped at `1400` (`adapter/outbound/tuic.go:187-194,208-209`, `listener/tuic/server.go:119-127`).
    - `v4` (`transport/tuic/v4/packet.go:125-168`): no fragmentation; rejects `len(p) > maxUdpRelayPacketSize` with `DatagramTooLargeError`.
    - `v5` (`transport/tuic/v5/packet.go:178-197`, `v5/frag.go:17-49`): fragments payloads `> maxUdpRelayPacketSize` (`MaxFragSize = 1200 - PacketOverHead - 3`), sets `ADDR.TYPE = AtypNone (255)` on non-first fragments (`v5/frag.go:46`, `v5/protocol.go:413`), and catches `quic.DatagramTooLargeError` to dynamically re-fragment using `tooLarge.MaxDatagramPayloadSize - PacketOverHead` (`v5/packet.go:190-193`). Also uses datagrams for v5 `Heartbeat` (`v5/client.go:84,214-221`).
  - **ShadowQUIC**: `EnableDatagrams: true`, `MaxDatagramFrameSize: 1400` (`adapter/outbound/shadowquic.go:117-119,145-146`). Encodes `[id: u16 BE][payload]` (`transport/shadowquic/protocol.go:121-136`) and buffers up to `maxPendingPacketsPerID = 32` datagrams arriving before the control stream maps `id → socks5.Addr` (`transport/shadowquic/state.go:14,139-162`).
  - **MASQUE**: `EnableDatagrams: true` on both `quic.Config` (`adapter/outbound/masque.go:210-214`) and `http3.Transport` (`transport/masque/masque.go:110-111`), carrying RFC 9297/9484 HTTP/3 datagrams (`Quarter Stream ID` + `Context ID = 0` + raw IP packet).
- **Quinn support** (<https://docs.rs/quinn/latest/quinn/struct.Connection.html>, <https://docs.rs/quinn-proto/latest/quinn_proto/struct.TransportConfig.html>):
  - Enabled whenever `TransportConfig::datagram_receive_buffer_size(Some(bytes))` is set (default enabled in `quinn-proto`; `None` disables RFC 9221 and omits the `max_datagram_frame_size` transport parameter).
  - Outbound queue bounded by `TransportConfig::datagram_send_buffer_size(bytes)` (drops oldest unsent datagrams when full).
  - `Connection::max_datagram_size(&self) -> Option<usize>` returns the live max payload size (reflecting peer's `max_datagram_frame_size` and current path MTU) — directly replaces mihomo's reactive `DatagramTooLargeError` check (and `send_datagram` also returns `Err(SendDatagramError::TooLarge)`).
  - `Connection::send_datagram(Bytes)` (sync enqueue) / `send_datagram_wait(Bytes)` (async backpressure) and `Connection::read_datagram().await` map 1:1 to `quic-go`'s `SendDatagram`/`ReceiveDatagram`.

### 2.2 0-RTT & Early Data
- **mihomo usage**:
  - **Client**: `transport.DialEarly(...)` when `option.Early == true` (`transport/tuic/common/dial.go:45-46`, `transport/shadowquic/dial.go:45-46`) — enabled by TUIC `reduce-rtt` (`adapter/outbound/tuic.go:45,114`), ShadowQUIC `zero-rtt` (explicitly installs `tls.NewLRUClientSessionCache(1)`, `adapter/outbound/shadowquic.go:111-115`), and Hysteria2 (`adapter/outbound/hysteria2.go:229`).
  - **Server**: `quic.ListenEarly` + `Allow0RTT: true` (`transport/tuic/server.go:216`, `listener/tuic/server.go:102`, `transport/shadowquic/server.go:39`, `listener/shadowquic/server.go:130`).
  - **Distinction**: TUIC v4 `fast-open` (`adapter/outbound/tuic.go:52`, `v4/client.go:327-329`) and Hysteria1 `fast-open` (`adapter/outbound/hysteria.go:127`, `core/client.go:202-223`) are **application-layer** optimistic stream return (deferring `ReadResponse` until first `Read()`), independent of QUIC 0-RTT.
  - **TUIC v5 auth token**: Calls `state.TLS.ExportKeyingMaterial(uuid_bytes, password_bytes, 32)` (`transport/tuic/v5/protocol.go:141-149`), which in `quinn` maps directly to `Connection::export_keying_material(&mut out, &uuid, password.as_bytes())` (<https://docs.rs/quinn/latest/quinn/struct.Connection.html#method.export_keying_material>). Note: during 0-RTT before handshake completion, verify `export_keying_material` availability (in RFC 9001/TLS 1.3 standard exporters require the handshake secret, available once ServerHello is processed; wait for handshake or `into_0rtt` only for TUIC v4/ShadowQUIC).
- **Quinn support** (<https://docs.rs/quinn/latest/quinn/struct.Connecting.html#method.into_0rtt>):
  - Client: set `rustls_cfg.enable_early_data = true` + configure a `rustls::client::Resumption` session store; call `connecting.into_0rtt()` → `Ok((conn, zero_rtt_accepted))` or `Err(connecting)` fallback to 1-RTT.
  - Server: `Incoming::accept()?.into_0rtt()` allows accepting early streams/datagrams before handshake finishes (matching `quic.ListenEarly`).

### 2.3 UDP Packet Obfuscation & Port Hopping
- **mihomo implementations**:
  - **Hysteria2**: `salamander` (8-byte random salt + `BLAKE2b-256(password || salt)` repeating XOR, <https://v2.hysteria.network/docs/developers/Protocol/>) and `gecko` (`obfs-min-packet-size`, `obfs-max-packet-size`, `adapter/outbound/hysteria2.go:49-52,146-163`), plus UDP port hopping (`ports`, `hop-interval` range `min=5s`, `default=30s`, `hysteria2.go:29-30,237-265`).
  - **Hysteria1**: `XPlusObfuscator` (16-byte random salt + `SHA-256(key || salt)` repeating XOR, `transport/hysteria/obfs/xplus.go:10-44`), `ObfsUDPConn` (`conns/udp/obfs.go:12-60`), `ObfsWeChatUDPConn` (13-byte fixed header `0xa1 0x08 [sn:u32] 0x00 0x10 0x11 0x18 0x30 0x22 0x30`, `conns/wechat/obfs.go:58-79`), `ObfsFakeTCPConn` (`conns/faketcp/obfs.go:13-61`), and `ObfsUDPHopClientPacketConn` (`conns/udp/hop.go:24-227`).
  - **Key port-hopping detail**: `ObfsUDPHopClientPacketConn` rotates `(local socket, remote server port)` every `hopInterval`, **retaining `prevConn` alongside `currentConn`** so in-flight return packets on the old 4-tuple are still drained into `recvQueue` while rewriting reported source `addr` to a stable logical `serverAddr` (`hop.go:155-205`). On the server side, TUIC sets `DisablePathManager: true` to tolerate port hopping (`listener/tuic/server.go:103`).
- **Quinn support via `AsyncUdpSocket`** (<https://docs.rs/quinn/latest/quinn/struct.Endpoint.html#method.new_with_abstract_socket>, <https://docs.rs/quinn/latest/quinn/trait.AsyncUdpSocket.html>):
  - `Endpoint::new_with_abstract_socket(endpoint_cfg, server_cfg, Arc::new(obfs_socket), runtime)` intercepts **every** raw UDP datagram cleanly without `unsafe`:
    - `try_send(&self, transmit: &Transmit<'_>)`: obfuscates `transmit.contents` into a scratch buffer (and rewrites destination port for port hopping) before forwarding to the inner `UdpSocket`.
    - `poll_recv(&self, cx, bufs, meta)`: receives from inner socket(s) (both `current` and `prev` during port-hop overlap), deobfuscates in-place, drops invalid/short packets (looping without returning error, matching `conns/udp/obfs.go:40-46`), and rewrites `meta[i].addr` to the logical server `SocketAddr` so Quinn does not treat a port hop as an invalid peer address.
    - **Mandatory GSO override**: `fn max_transmit_segments(&self) -> usize { 1 }` (and handle `transmit.segment_size` if ever `Some`) so Quinn never coalesces multiple QUIC packets into a single `Transmit` buffer that would be obfuscated as one oversized datagram.
    - **MTU overhead trap**: Salamander (+8 B), XPlus (+16 B), and WeChat (+13 B + 16 B) expand every UDP payload. Configure `TransportConfig::initial_mtu(1200)` and `mtu_discovery_config` upper bound reduced by obfuscation overhead (or `None` when `disable-mtu-discovery: true`) so outer UDP packets do not exceed path MTU and get silently blackholed.
    - Also cleanly integrates Mahoro's `dialer-proxy` (UDP-over-proxy relay), `interface-name`, `routing-mark`, and Android `protect()` fd hooks directly inside the `AsyncUdpSocket` wrapper.

### 2.4 MASQUE (RFC 9484 CONNECT-IP, H3 L4 Proxy, H2 Fallback) & Hysteria2 HTTP/3
- **mihomo's 3 MASQUE modes** (`adapter/outbound/masque.go`, `transport/masque/`):
  1. **Default H3 CONNECT-IP (`network: ""` / `"h3"`)** (`transport/masque/masque.go:109-224`, `adapter/outbound/masque.go:158-250,333-427`):
     - Self-signed ephemeral ECDSA client cert from `private-key` + peer ECDSA public-key pinning via `VerifyConnection` (`InsecureSkipVerify: true`, `masque.go:38-104`).
     - QUIC config: `EnableDatagrams: true`, `InitialPacketSize: 1242`, `KeepAlivePeriod: 30s` (`adapter/outbound/masque.go:210-214`), **`ConnectionIDLength: 20`** (`masque.go:270-271` — without 20-byte CID, Cloudflare backend occasionally throws `PROTOCOL_VIOLATION`).
     - HTTP/3 config: `EnableDatagrams: true`, `AdditionalSettings: { 0x276: 1 }` (deprecated draft-00 `SETTINGS_H3_DATAGRAM_00` required by Cloudflare WARP, `masque.go:112-118`), `DisableCompression: true`.
     - Handshake: waits for peer `SETTINGS`, verifies `settings.EnableDatagrams` (intentionally ignores `EnableExtendedConnect` for Cloudflare via `ignoreExtendedConnect = true`, `masque.go:129,186-194`), sends Extended `CONNECT` with `:protocol = "cf-connect-ip"`, `Capsule-Protocol: ?1`, `User-Agent: ""` (`masque.go:124-129,196-214`), requires HTTP `200`, then writes RFC 9484 `ROUTE_ADVERTISEMENT` capsule (`0.0.0.0–255.255.255.255` and `::–ffff:..:ffff`, `masque.go:138-159`).
     - Data plane: `connectip.Conn` carries raw IP packets in HTTP/3 datagrams (`Quarter Stream ID` + `Context ID 0`), bridged to userspace IP stack (`ipStack` → Mahoro's ADR-008 `smoltcp`, `adapter/outbound/masque.go:239,377-424`).
  2. **H3 L4 Proxy (`network: "h3-l4proxy"`)** (`transport/masque/l4proxy.go:17-137`, `adapter/outbound/masque.go:158,224-230,441-462`):
     - Default SNI `consumer-masque-proxy.cloudflareclient.com` (`l4proxy.go:18`); TCP-only (UDP rejected, `masque.go:226-229,494-496`).
     - Plain HTTP/3 `CONNECT` streams (`l4proxy.go:94-114`) over a single shared QUIC/H3 connection. (Go uses an `unsafe.Pointer` cast at `l4proxy.go:122-124` to fetch `*quic.Conn` for `LocalAddr`/`RemoteAddr` — trivial to avoid in Rust by holding a cloned `quinn::Connection`.)
  3. **HTTP/2 CONNECT-IP (`network: "h2"`)** (`transport/masque/client_h2.go:24-325`, `adapter/outbound/masque.go:180-208`):
     - TLS ALPN `["h2"]` with no HTTP/1.1 fallback; plain `CONNECT` with headers `cf-connect-proto: cf-connect-ip`, `pq-enabled: false`, `User-Agent: ""` (`client_h2.go:32-41,86-101`).
     - Carries IP packets inside RFC 9297 `DATAGRAM` capsules (`type = 0`, QUIC varint type + varint length + IP payload) on the HTTP/2 request/response body (`client_h2.go:24,279-318`), decrementing IPv4 TTL (and recomputing header checksum) / IPv6 Hop Limit (`client_h2.go:210-268`).
- **`hyperium/h3` + `h3-quinn` + `h3-datagram` assessment** (<https://docs.rs/h3/latest/h3/>, <https://docs.rs/h3-quinn/latest/h3_quinn/>, <https://docs.rs/h3-datagram/latest/h3_datagram/>):
  - **What works**: `h3` + `h3-quinn` supports standard HTTP/3 client/server requests (`h3-l4proxy`, Hysteria2 client `/auth` POST, Hysteria2 unauthenticated masquerade) and `h3-datagram` defines RFC 9297 `DatagramConnectionExt`/`SendDatagram`/`RecvDatagram` traits.
  - **Where `hyperium/h3` falls short for MASQUE & Hysteria2**:
    1. **No arbitrary custom `SETTINGS`**: `h3::client::Builder` has no `additional_settings(id, val)` API to emit Cloudflare's non-standard `SETTINGS_H3_DATAGRAM_00 = 0x276: 1` (`masque.go:117`).
    2. **Restricted `:protocol` enum**: `h3::ext::Protocol` exposes `Protocol::WEB_TRANSPORT` and `Protocol::CONNECT_UDP` (<https://docs.rs/h3/latest/h3/ext/struct.Protocol.html>), not `"cf-connect-ip"` or `"connect-ip"`, and `h3` strictly checks server `SETTINGS_ENABLE_CONNECT_PROTOCOL` (whereas Cloudflare requires `ignoreExtendedConnect = true`, `masque.go:189`).
    3. **No RFC 9297/9484 Capsule codec**: Neither `h3` nor `h3-datagram` implements `ROUTE_ADVERTISEMENT` / `ADDRESS_ASSIGN` / `DATAGRAM` capsule encoding/decoding (only third-party experimental crates like `h3-masque` attempt it).
    4. **Hysteria2 server stream hijacking**: `h3::server::Connection` owns `accept_bi()` on the `h3_quinn::Connection`. Once a Hysteria2 client authenticates (`POST /auth` → `233`), subsequent client bidi streams are **raw Hysteria2 TCPRequest streams prefixed with varint `0x401`** (not HTTP/3 `HEADERS` frames).
  - **Recommended Rust design**:
    - Use `h3` + `h3-quinn` for `h3-l4proxy` and Hysteria2 client auth (client keeps cloned `quinn::Connection` for raw `open_bi()` + `send_datagram()`/`read_datagram()`).
    - Write a small (~400 LOC), zero-`unsafe` pure-Rust **RFC 9114/9297/9484 micro-codec** directly on `quinn::Connection` (control uni-stream `SETTINGS` with `0x33: 1` + `0x276: 1`, QPACK static-table `HEADERS` for `CONNECT :protocol=cf-connect-ip`, RFC 9297 Capsules on the CONNECT stream, RFC 9297 `Quarter-Stream-ID` + `Context-ID=0` QUIC datagrams) for MASQUE CONNECT-IP — and reuse the same minimal QPACK/H3 frame parser for Hysteria2 server auth/stream demux (forwarding unauthenticated requests to `h3::server` masquerade). Use `h2` crate directly for MASQUE `network: h2` (`client_h2.go`).

---

## 3. Exact Gaps & Traps: `quinn` vs `metacubex/quic-go`

| # | Area | `metacubex/quic-go` (mihomo) | `quinn` / `quinn-proto` / `rustls` | Impact & Required Mitigation |
|---|---|---|---|---|
| 1 | **Post-handshake CC swap** | `quicConn.SetCongestionControl(cc)` anytime (`hysteria/core/client.go:121`, `shadowquic/client.go:87`, `tuic.go:118`, `masque.go:275`) | `ControllerFactory` bound once in `TransportConfig` before connect | Wrap CC in a `DynamicController` backed by a shared handle (`Arc<Mutex<...>>` / atomics) to swap Brutal/BBR after auth/negotiation |
| 2 | **Pacing rate control** | CC owns `Pacer` (`TimeUntilSend`, `HasPacingBudget`; `brutal.go:52-58`, `bbr_sender.go:403-410`) | `quinn-proto` `Pacer` hardcodes `1.25 * window / smoothed_rtt` (`quinn-proto/src/connection/pacing.rs`, `quinn#2286`); `ControllerMetrics::pacing_rate` is unused by `Pacer` | Calibrate Brutal `window()` for `1.25x` pacer or patch `quinn-proto` to let `Controller` supply optional pacing rate (also fixes BBR `STARTUP`/`DRAIN`/`PROBE_BW` gains & low-BW burst floor) |
| 3 | **Per-packet loss count** | `CongestionControlEx::OnCongestionEventEx` passes `[]AckedPacketInfo` & `[]LostPacketInfo` (`brutal.go:87-100`) | `Controller::on_congestion_event` passes aggregated `lost_bytes: u64` (`0` for ECN) | Estimate `lost_pkts = lost_bytes.div_ceil(mtu)` or compute byte-weighted `ack_rate` in Brutal's 5s sliding window |
| 4 | **BBR maturity & profiles** | Ported QUICHE BBRv1 & BBRv2 with `conservative`/`standard`/`aggressive` profiles (`congestion_v2/bbr_sender.go:93-148`) | Built-in `BbrConfig` is **experimental** (`quinn#1254`) with no profiles | Implement custom `BbrV2Controller` porting `transport/tuic/congestion_v2/` cleanly |
| 5 | **QUIC v2 (RFC 9369)** | Supported via `quic.Version2` (`transport/shadowquic/quic_version.go:34-35`) | Mainline `quinn` historically v1-only (`0x00000001`); RFC 9369 (`0x6b3343cf`) tracked in `quinn-rs/quinn#2740` | Track upstream `quinn#2740` or carry RFC 9369 salt/label/packet-type patch in workspace fork for ShadowQUIC `v2` |
| 6 | **ShadowQUIC JLS TLS & Initial forwarding** | `metacubex/jls-tls` + `metacubex/jls-quic-go` (`go.mod:27-28`, `adapter/outbound/shadowquic.go:104-110`, `listener/shadowquic/server.go:88-120`) | Stock `rustls` cannot mutate `ClientHello`/`ServerHello` `Random` with JLS GCM auth or forward failed QUIC Initials to upstream | Reuse upstream Rust `spongebob888/shadowquic` `quinn-jls` / `rustls-jls` (or isolate behind optional Cargo feature `proto-shadowquic`) |
| 7 | **Empty SNI (`disable-sni`)** | `tlsConfig.ServerName = ""` + `InsecureSkipVerify = true` (`adapter/outbound/tuic.go:223-226`) | `QuicClientConfig::start_session` parses `server_name` via `ServerName::try_from`, failing `""` with `ConnectError::InvalidServerName` (`quinn-proto/src/crypto/rustls.rs`) | Set `rustls_cfg.enable_sni = false` (<https://docs.rs/rustls/latest/rustls/client/struct.ClientConfig.html#structfield.enable_sni>) + custom `ServerCertVerifier`, and pass a dummy valid hostname (e.g. `"localhost"`) to `endpoint.connect()` |
| 8 | **`MaxDatagramFrameSize` knob** | Explicit `quic.Config.MaxDatagramFrameSize` (`tuic.go:208`, `shadowquic.go:145`) | Derived from `datagram_receive_buffer_size` + live path MTU (`Connection::max_datagram_size()`) | Size `datagram_receive_buffer_size` >= target frame size and clamp outgoing UDP fragments to `min(configured_max, conn.max_datagram_size())` |
| 9 | **GSO vs UDP Obfuscation** | `net.PacketConn` writes 1 packet per `WriteTo` (`obfs.go:50-60`); `quic-go` disables GSO on non-raw `*net.UDPConn` | `AsyncUdpSocket` supports GSO via `Transmit::segment_size` | Override `AsyncUdpSocket::max_transmit_segments() -> 1` in all obfs/hop wrappers and lower `initial_mtu` / PMTUD max by obfs header overhead (8–29 B) |
| 10 | **20-byte Connection IDs** | `quic.Transport{ConnectionIDLength: 20}` required for Cloudflare MASQUE (`adapter/outbound/masque.go:270-271`) | `EndpointConfig` defaults to 8-byte `HashedConnectionIdGenerator` | Supply custom `ConnectionIdGenerator` via `EndpointConfig::cid_generator` with `cid_len() == 20` |
| 11 | **Port hopping dual-socket & server path manager** | Client keeps `prevConn` + `currentConn` open (`hop.go:155-181`); server sets `DisablePathManager: true` (`listener/tuic/server.go:103`) | `Endpoint::rebind` / `rebind_abstract` replaces the single socket immediately (dropping in-flight packets on old local port) | Implement dual-socket overlap inside custom `AsyncUdpSocket` (polling both sockets & normalizing `RecvMeta.addr`) instead of calling `Endpoint::rebind` |
| 12 | **Flow control & `SingleUse` transport** | Separate `Initial*` and `Max*` stream/conn windows (`tuic.go:200-218`); `SetSingleUse(true)` auto-closes transport + `PacketConn` (`common/dial.go:41-42`) | Single `stream_receive_window` + `receive_window` (`VarInt`); `Endpoint` owns socket until dropped/closed | Map `Max*ReceiveWindow` to `TransportConfig::stream_receive_window`/`receive_window` (and `send_window`), and explicitly `endpoint.close()` / drop per-connection endpoints on teardown to avoid fd leaks |
| 13 | **MASQUE H3 quirks & Hysteria2 H3/raw demux** | `http3.Transport.AdditionalSettings` (`0x276: 1`), `ignoreExtendedConnect`, raw `RequestStream` (`masque.go:112-223`); `sing-quic` demuxes H3 vs raw `0x401` streams | `h3` lacks arbitrary `SETTINGS`, lacks `cf-connect-ip` `Protocol`, lacks Capsules, and `h3::server` consumes all `accept_bi()` | Implement minimal H3/QPACK/Capsule codec over `quinn::Connection` for MASQUE CONNECT-IP & Hysteria2 server demux; keep `h3-quinn` for `h3-l4proxy` & Hysteria2 client/masquerade |
| 14 | **ECDSA pubkey pinning & ECH** | `tls.Config.VerifyConnection` (`masque.go:75-85`), `Fingerprint` (`ca.GetTLSConfig`), `ECHOpts` (`hysteria2.go:225`) | `rustls` `ServerCertVerifier` trait + `rustls::client::EchMode` (stable in `rustls` 0.23+) | Implement reusable `PinningCertVerifier` (SPKI / SHA-256 fingerprint / `skip-cert-verify`) in `mahoro-tls`; wire `EchMode` into `QuicClientConfig` |
