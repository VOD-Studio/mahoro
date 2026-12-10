# quinn-proto-jls

Vendored from the crates.io `quinn-proto-jls` 0.4.1 release at source revision `6afb0d35e064db6fcb5eb021f8acb60d84d4ff5b`. The original MIT and Apache-2.0 licenses are included. [Registry release](https://crates.io/crates/quinn-proto-jls/0.4.1)

Mahoro adds QUIC v2 packet types, TLS key selection, and Retry integrity. `EndpointConfig::supported_versions` can enable v1 and v2 on one endpoint. A valid Version Negotiation response can select a mutually supported version for a fresh handshake. When the peer sends authenticated `version_information`, a negotiating client verifies that it confirms the switch. The pinned mihomo peer omits this parameter, so ShadowQUIC also supports a legacy retry followed by normal JLS authentication. [RFC 9369](https://www.rfc-editor.org/rfc/rfc9369.html) · [RFC 9368](https://www.rfc-editor.org/rfc/rfc9368.html)

ShadowQUIC builds its TLS configs with `crypto::rustls::mihomo_quic_provider`. For QUIC v2 JLS sessions with a peer that omits `version_information`, this provider uses the pinned Mihomo peer's `quic ku` label during 1-RTT key updates. All other derivations use the negotiated version's labels, and standard peers use `quicv2 ku` for v2 updates. The adapter delegates HKDF to ring without exporting the traffic secrets. The RFC 9369 vector and live key updates exercise the behavior against the pinned rustls-jls release. [RFC 9369 §3.3.2](https://www.rfc-editor.org/rfc/rfc9369.html#section-3.3.2)

Mahoro supplies `EndpointConfig::jls_packet_forwarder` so a ShadowQUIC listener can hand unauthenticated traffic to the configured UDP tunnel. The hook receives captured datagrams, unsupported-version probes, and subsequent packets for the forwarding path. Known QUIC connections keep their own packet routes.

For a JLS listener with this hook, the endpoint retains original datagrams until the TLS ClientHello has been reassembled and authenticated. The local connection waits before sending handshake traffic. Successful authentication releases the capture. Failed authentication removes the local route and replays the captured datagrams in arrival order. Captures are bounded per connection, per source IP and per endpoint. [RFC 9000 §7.5](https://www.rfc-editor.org/rfc/rfc9000.html#section-7.5) · [RFC 9001 §4.3](https://www.rfc-editor.org/rfc/rfc9001.html#section-4.3)

`congestion::BrutalConfig` installs a fixed-bandwidth QUIC Brutal controller. It schedules sends with its own token bucket and adjusts the rate using recent ACK and loss counts. The default token bucket starts with a ten-packet burst or four milliseconds of traffic, whichever is larger. Hysteria 1 selects `BrutalConfig::hysteria`, with a two-millisecond interval, a 1252-byte initial packet size, and a window based on the greater of the latest and smoothed RTT. The tests compare both profiles with the corresponding pinned Mihomo implementation.

`congestion::MetaBbrV1Config` implements the QUIC controller selected by Mihomo's `bbr_meta_v1` option. The pinned sender bases its pacer on the congestion window and smoothed RTT. It uses individual packet feedback for round tracking, RTT probing, ACK aggregation and loss recovery. Compare the recorded Go trace against the Rust test, and exercise the named inbound and outbound with the loopback script. [Pinned Mihomo controller](https://github.com/MetaCubeX/mihomo/blob/0455d0d28c4526937380505153e65a843d8612e8/transport/tuic/congestion/bbr_sender.go)

`congestion::MetaBbrV2Config` uses the per-packet feedback to estimate delivery rate and ACK aggregation. It implements the conservative, standard and aggressive profiles used by `bbr_meta_v2` and `bbr`. The Go trace covers startup, drain, recovery and RTT probing. [Pinned Mihomo controller](https://github.com/MetaCubeX/mihomo/blob/0455d0d28c4526937380505153e65a843d8612e8/transport/tuic/congestion_v2/bbr_sender.go)

`TransportConfig::keep_alive_within_idle_timeout` caps the keep-alive interval at half the negotiated idle timeout, as quic-go does. It is off by default and TUIC turns it on, so a heartbeat longer than half the server's idle timeout still keeps the connection open.

`TransportConfig::congestion_controller_switch` can associate a separate selection handle with each connection. A selection replaces the send controller and its pacing state on the next QUIC driver poll. Existing streams, RTT history and in-flight packets carry over. The loopback probe switches from CUBIC to Brutal while an authenticated stream is open.

```sh
cargo test --manifest-path vendor/quinn-proto-jls/Cargo.toml --target-dir target/quinn-proto-jls
cargo build --manifest-path rust/app-cases/fixtures/shadowquic-carrier/Cargo.toml --target-dir target/quinn-proto-jls
python3 rust/app-cases/shadowquic-carrier-parity.py
python3 rust/app-cases/shadowquic-inbound-parity.py --key-updates
python3 rust/app-cases/shadowquic-inbound-parity.py --fragmented-initials
go -C reference/mihomo run ../../rust/app-cases/fixtures/shadowquic-brutal-trace.go
go -C reference/mihomo run ../../rust/app-cases/fixtures/hysteria-brutal-trace.go
go -C reference/mihomo run ../../rust/app-cases/fixtures/shadowquic-bbr-v1-trace.go
python3 rust/app-cases/shadowquic-outbound-parity.py --inbound --bbr-meta-v1
python3 rust/app-cases/shadowquic-outbound-parity.py --inbound --bbr-meta-v1 --dialer-proxy
go -C reference/mihomo run ../../rust/app-cases/fixtures/shadowquic-bbr-v2-trace.go | diff - rust/app-cases/fixtures/shadowquic-bbr-v2-trace.txt
python3 rust/app-cases/shadowquic-outbound-parity.py --inbound --bbr-meta-v2
python3 rust/app-cases/shadowquic-outbound-parity.py --inbound --bbr-meta-v2 --dialer-proxy
target/quinn-proto-jls/debug/mahoro-shadowquic-carrier-probe brutal-loopback v1
target/quinn-proto-jls/debug/mahoro-shadowquic-carrier-probe brutal-loopback v2
```
