# OpenVPN control messages and packet framing

This standalone Rust crate implements the plain control packet fields and TCP length prefix. The decoder borrows payload data and accepts partial TCP reads, so the caller can keep a partially buffered frame without losing the next packet.

The pinned Mihomo oracle generates ten vectors with its actual control packet and TCP packet encoders. The vectors cover client and server resets, soft reset, control messages, standalone acknowledgments and an eight-entry acknowledgment window. Rust compares the encoder bytes and decoded fields, including every partial TCP frame boundary and concatenated frames. A separate test covers the full 65,535-byte TCP packet length.

Run from the repository root with the pinned Go dependencies cached.

```sh
unit="$PWD/rust/units/openvpn-framing-rs"
scratch_parent="$PWD/target/mahoro-parity-tmp"
mkdir -p "$scratch_parent"
scratch=$(mktemp -d "$scratch_parent/openvpn-framing.XXXXXX")
export TMPDIR="$scratch" GOTMPDIR="$scratch"
GOWORK=off GOPROXY=off GOSUMDB=off go -C reference/mihomo \
  run -mod=readonly "$unit/tests/reference.go" > "$scratch/go-wire.tsv"
cmp "$unit/tests/go-wire.tsv" "$scratch/go-wire.tsv"
cargo test --offline --manifest-path "$unit/Cargo.toml" --target-dir "$scratch/rust-target"
```

The following sections cover reliable delivery, TLS sessions and the data channel. The daemon outbound adapter is pending.

## tls-crypt control protection

`tls_crypt::TlsCrypt` protects and opens control packets using the directional keys in the 256-byte static key. The authenticated packet ID and timestamp are returned for use by a future control session. The pinned Go TLS-crypt implementation supplies six exact vectors covering client and server resets, acknowledgment, control records spanning multiple AES blocks and a soft reset with a rotated key ID. Rust writes the same bytes and reads the resulting packets in both roles.

```sh
GOWORK=off GOPROXY=off GOSUMDB=off go -C reference/mihomo \
  run -mod=readonly "$unit/tests/tls-crypt-reference.go" > "$scratch/go-tls-crypt.tsv"
cmp "$unit/tests/go-tls-crypt.tsv" "$scratch/go-tls-crypt.tsv"
cargo test --offline --manifest-path "$unit/Cargo.toml" --target-dir "$scratch/rust-target"
```

The static key decoder accepts both raw hexadecimal and the OpenVPN Static key block. Four pinned Go parser vectors cover raw input, uppercase and CRLF, an intervening comment at an odd nibble boundary, and marker suffixes.

```sh
GOWORK=off GOPROXY=off GOSUMDB=off go -C reference/mihomo \
  run -mod=readonly "$unit/tests/static-key-reference.go" > "$scratch/go-static-key.tsv"
cmp "$unit/tests/go-static-key.tsv" "$scratch/go-static-key.tsv"
```

## tls-auth control protection

`tls_auth::TlsAuth` covers the five HMAC digests and three key directions selected by pinned Mihomo. The differential checks 15 records covering both directional key slots, an omitted key direction, and the SHA-1 alias and default SHA-256 selection. Go and Rust produce identical bytes and agree on the authenticated packet ID, timestamp and decoded control message.

```sh
GOWORK=off GOPROXY=off GOSUMDB=off go -C reference/mihomo \
  run -mod=readonly "$unit/tests/tls-auth-reference.go" > "$scratch/go-tls-auth.tsv"
cmp "$unit/tests/go-tls-auth.tsv" "$scratch/go-tls-auth.tsv"
```

## tls-crypt-v2 client reset

`tls_crypt_v2::TlsCryptV2` loads the client PEM and uses its static material with the v1 directional codec. It sends the existing wrapped key with the initial V3 reset and any retransmission of that reset. Four pinned vectors cover those two resets, ordinary following control traffic and a protected server reply. The Go probe captures the actual reset and retransmission from the control channel before fixing the wall-clock timestamp.

```sh
GOWORK=off GOPROXY=off GOSUMDB=off go -C reference/mihomo \
  run -mod=readonly "$unit/tests/tls-crypt-v2-reference.go" > "$scratch/go-tls-crypt-v2.tsv"
cmp "$unit/tests/go-tls-crypt-v2.tsv" "$scratch/go-tls-crypt-v2.tsv"
```

## Control acknowledgments

The scheduler preserves pending acknowledgments beyond the current packet budget and repeats recent IDs on subsequent control packets. Dedicated ACKs carry up to eight IDs on protected channels and up to four on plain channels. Twenty-four pinned control-channel observations cover both budgets, duplicate queue requests, pending tails, recent-ID ordering and reset on a new key epoch.

```sh
GOWORK=off GOPROXY=off GOSUMDB=off go -C reference/mihomo \
  run -mod=readonly "$unit/tests/ack-reference.go" > "$scratch/go-ack.tsv"
cmp "$unit/tests/go-ack.tsv" "$scratch/go-ack.tsv"
```

## Reliable receive window

The receive window buffers up to the 12-message sequence range for the current key epoch. It releases only contiguous messages and lets callers re-acknowledge a retransmission without delivering its payload twice. Seven pinned control-channel stages compare the delivered message IDs and ACK batches after reordering, retransmissions, closing sequence gaps and a key epoch change. A native check covers the window boundary and the 32-bit sequence wrap.

```sh
GOWORK=off GOPROXY=off GOSUMDB=off go -C reference/mihomo \
  run -mod=readonly "$unit/tests/ack-reference.go" receive > "$scratch/go-receive.tsv"
cmp "$unit/tests/go-receive.tsv" "$scratch/go-receive.tsv"
```

## Reliable transmit queue

The transmit queue associates each outgoing reliable message with its original ID, opcode and payload. It removes acknowledgments for the current session and epoch, and retries remaining messages with the same current ACK batch. Nine pinned stages compare encoded sends and retransmissions, partial and complete acknowledgment, preservation of ACKs when there is nothing to retry, and the reset to message zero at a new epoch.

```sh
GOWORK=off GOPROXY=off GOSUMDB=off go -C reference/mihomo \
  run -mod=readonly "$unit/tests/ack-reference.go" transmit > "$scratch/go-transmit.tsv"
cmp "$unit/tests/go-transmit.tsv" "$scratch/go-transmit.tsv"
```

## Protected control replay window

The 64-packet replay window tracks authenticated packet IDs against their peer timestamp and local receipt time. An ordinary reliable retransmission can carry a fresh protected packet ID. Ten pinned stages compare admission for retransmission, an exact repeated datagram, reordering and timestamp rollover. A native test checks the 15-second backtrack duration, expired gaps and the 64-packet boundary. The window state belongs to the outer control session across TLS key epochs.

```sh
GOWORK=off GOPROXY=off GOSUMDB=off go -C reference/mihomo \
  run -mod=readonly "$unit/tests/ack-reference.go" replay > "$scratch/go-replay.tsv"
cmp "$unit/tests/go-replay.tsv" "$scratch/go-replay.tsv"
```

## Initial client control session

`client_control::ClientControl` combines the initial client/server reset, reliable queues, authenticated packet sequencing and ACKs. It accepts complete datagrams and lets a transport drive I/O. The live pinned Go control peer covers plain, tls-auth, tls-crypt and tls-crypt-v2. Each mode recovers a dropped client reset, retransmits a missing 1,100-byte control message, and delivers reordered server messages exactly once. Both peers finish with empty transmit queues. The fixture uses in-memory pipes.

The same peer initiates two consecutive soft resets per protection mode. The next reset is held while the previous TLS payload drains. Adopting it starts the reliable sequence at zero, acknowledges the peer's reset and preserves the outer protection counters. The loopback drops the first client answer, then verifies its retransmit and reorders two control records of the new epoch.

```sh
GOWORK=off GOPROXY=off GOSUMDB=off go -C reference/mihomo \
  build -mod=readonly -o "$scratch/control-peer" "$unit/tests/control-peer.go"
OPENVPN_CONTROL_GO_PEER="$scratch/control-peer" \
  cargo test --offline --manifest-path "$unit/Cargo.toml" --target-dir "$scratch/rust-target" \
    --test client_control -- --include-ignored
```

## TCP control stream and TLS

`tcp_control::TcpControl` exposes the initial control session as a blocking byte stream over an existing TCP connection. It retains incomplete frames across reads and segments TLS writes at 1,100 bytes. The pinned Go packet mux and control connection carry TLS 1.2 and TLS 1.3 for all four control modes. Each run verifies a private CA and DNS name, then compares 12 KiB in each direction while Rust uses short TCP reads and writes. Three verification runs covered 24 connections.

```sh
GOWORK=off GOPROXY=off GOSUMDB=off go -C reference/mihomo \
  build -mod=readonly -o "$scratch/tcp-tls-peer" "$unit/tests/tcp-tls-peer.go"
OPENVPN_TCP_TLS_GO_PEER="$scratch/tcp-tls-peer" \
  cargo test --offline --manifest-path "$unit/Cargo.toml" --target-dir "$scratch/rust-target" \
    --test tcp_control -- --include-ignored
```

## TLS key-method 2 records

The client encoder preserves options, credentials and peer metadata, including the 16-bit string length limit. The server decoder preserves a coalesced PUSH_REPLY or AUTH_FAILED tail and distinguishes incomplete standard four-string replies. Eight pinned Go vectors cover both directions, empty optionals, bytes without a trailing NUL, a shortened reply and the string-length boundary.

```sh
GOWORK=off GOPROXY=off GOSUMDB=off go -C reference/mihomo \
  run -mod=readonly "$unit/tests/key-method-reference.go" > "$scratch/go-key-method.tsv"
cmp "$unit/tests/go-key-method.tsv" "$scratch/go-key-method.tsv"
```

## Data-channel key derivation

The key-method PRF derives separate send and receive cipher and HMAC slots from the client pre-master secret, both random pairs and the two session IDs. Four pinned Go vectors compare AES-128, AES-192 and AES-256 key lengths and a changed server session ID. The derived key buffers and intermediate PRF state are cleared when released.

```sh
GOWORK=off GOPROXY=off GOSUMDB=off go -C reference/mihomo \
  run -mod=readonly "$unit/tests/key-derive-reference.go" > "$scratch/go-key-derive.tsv"
cmp "$unit/tests/go-key-derive.tsv" "$scratch/go-key-derive.tsv"
```

## AEAD data packets

`data_aead::DataChannel` protects V1 and V2 packets with AES-GCM at all three key sizes or ChaCha20-Poly1305. It checks the key epoch, authenticates before updating the replay window, accepts out-of-order delivery within the window and detects the sender rekey threshold. Forty-eight pinned Go data packets cover both directions and header formats, including a 1,170-byte record, reordering and exact retransmission rejection.

```sh
GOWORK=off GOPROXY=off GOSUMDB=off go -C reference/mihomo \
  run -mod=readonly "$unit/tests/data-aead-reference.go" > "$scratch/go-data-aead.tsv"
cmp "$unit/tests/go-data-aead.tsv" "$scratch/go-data-aead.tsv"
```

## CBC data packets

`data_cbc::DataChannel` protects V1 and V2 packets with AES-128, AES-192 or AES-256 in CBC mode and one of the five configured HMAC digests. Every packet uses a fresh IV. The receiver verifies the HMAC over the IV and ciphertext before decrypting and advances the replay window after successful authentication and decoding. Thirty pinned Go loopbacks verify both directions, empty and block-aligned plaintexts, a 1,170-byte packet, reordering and duplicate rejection.

```sh
unit="$PWD/rust/units/openvpn-framing-rs"
mkdir -p "$PWD/target/mahoro-parity-tmp"
scratch=$(mktemp -d "$PWD/target/mahoro-parity-tmp/openvpn-cbc.XXXXXX")
TMPDIR="$scratch" GOTMPDIR="$scratch" GOPROXY=off go -C reference/mihomo \
  build -mod=readonly -o "$scratch/data-cbc-peer" "$unit/tests/data-cbc-peer.go"
OPENVPN_DATA_CBC_GO_PEER="$scratch/data-cbc-peer" \
  cargo test --offline --manifest-path "$unit/Cargo.toml" --test data_cbc -- --include-ignored
```

## Pushed configuration

`push::PushReply` parses address assignment and routes, DNS, negotiated cipher lists, peer IDs, credential updates and continuation markers. It retains host addresses in the assigned prefixes and treats a net30 or point-to-point peer address as a host prefix. Subnet masks that cannot describe a route are skipped, as in the pinned parser. A continuation segment can omit addresses pending assembly.

The pinned Go parser supplies nine valid replies covering IPv4 and IPv6, scoped DNS, net30 addressing, multiple cipher options, padded and unpadded user names, credential replacement and continuation fields. The Cargo test compares the parsed fields.

```sh
GOWORK=off GOPROXY=off GOSUMDB=off go -C reference/mihomo \
  run -mod=readonly "$unit/tests/push-reference.go" > "$scratch/go-push.json"
cmp "$unit/tests/go-push.json" "$scratch/go-push.json"
cargo test --offline --manifest-path "$unit/Cargo.toml" --target-dir "$scratch/rust-target"
```

`PushStream` assembles NUL-delimited control text across TLS reads, preserving incomplete tails and merging PUSH_REPLY continuation segments in wire order. A pinned Go overlay records eleven steps covering a split AUTH_PENDING, timeout bounds, split and coalesced replies, authentication failure and server closure.

```sh
python3 - "$PWD/reference/mihomo/transport/openvpn/mahoro_push_stream_test.go" \
  "$unit/tests/push-stream-reference_test.go" "$scratch/push-stream-overlay.json" <<'PYCODE'
import json, sys
from pathlib import Path
virtual, fixture, output = sys.argv[1:]
Path(output).write_text(json.dumps({"Replace": {virtual: fixture}}))
PYCODE
GOWORK=off GOPROXY=off GOSUMDB=off go -C reference/mihomo test -mod=readonly \
  -overlay "$scratch/push-stream-overlay.json" ./transport/openvpn \
  -run '^TestMahoroPushStreamReference$' -v -count=1 > "$scratch/go-push-stream.log"
sed -n '/^GO_PUSH_STREAM_BEGIN$/,/^GO_PUSH_STREAM_END$/{ /^GO_PUSH_STREAM_/d; p; }' \
  "$scratch/go-push-stream.log" > "$scratch/go-push-stream.json"
cmp "$unit/tests/go-push-stream.json" "$scratch/go-push-stream.json"
```

## Data cipher selection

The cipher policy follows the pinned server-list order, supports the legacy single-cipher push and retains the configured fallback behavior. Thirteen pinned Go vectors cover aliases, list precedence, choices without local preferences, no common cipher and a server that supplies no cipher options.

```sh
GOWORK=off GOPROXY=off GOSUMDB=off go -C reference/mihomo \
  run -mod=readonly "$unit/tests/cipher-policy-reference.go" > "$scratch/go-cipher-policy.tsv"
cmp "$unit/tests/go-cipher-policy.tsv" "$scratch/go-cipher-policy.tsv"
```

## Inline client configuration

`ClientConfig::prepare` normalizes the install profile's transport, device, cipher, auth digest and compression setting. It validates inline PEM, credentials and timers, preserves an explicit zero transition window, and prepares plain, tls-auth, tls-crypt or tls-crypt-v2 protection. Twenty-three pinned Go profiles compare seven accepted configurations and sixteen diagnostics.

```sh
unit="$PWD/rust/units/openvpn-framing-rs"
mkdir -p "$PWD/target/mahoro-parity-tmp"
scratch=$(mktemp -d "$PWD/target/mahoro-parity-tmp/openvpn-config.XXXXXX")
TMPDIR="$scratch" GOTMPDIR="$scratch" GOPROXY=off go -C reference/mihomo \
  run -mod=readonly "$unit/tests/client-config-reference.go" > "$scratch/go-client-config.json"
cmp "$unit/tests/go-client-config.json" "$scratch/go-client-config.json"
```

`PreparedClient::tls_config` uses the configured inline CA roots and verifies the server's certificate chain and TLS signatures. The pinned install profile leaves SNI disabled and uses full handshakes for new key epochs. When the profile has an identity, rustls presents that certificate and key. Native TLS 1.2 and 1.3 checks verify mutual authentication and rejection of an unrelated root. [Rustls chain verification](https://docs.rs/rustls/latest/rustls/client/fn.verify_server_cert_signed_by_trust_anchor.html)

`ClientRandoms::generate` uses operating-system entropy for fresh key-method records. The live pinned rekey gate now uses those records for both the initial and the replacement epoch.

## Initial TLS negotiation

`client_options` formats the install profile's key-method options and peer metadata. Seven pinned Go fixtures cover TCP and UDP, all seven ciphers, digest normalization, the compression advertisement, sorted custom fields and built-in field precedence. The TLS loopback verifies this text in the actual key-method record for both AEAD and CBC.

```sh
unit="$PWD/rust/units/openvpn-framing-rs"
mkdir -p "$PWD/target/mahoro-parity-tmp"
scratch=$(mktemp -d "$PWD/target/mahoro-parity-tmp/openvpn-client-options.XXXXXX")
TMPDIR="$scratch" GOTMPDIR="$scratch" GOPROXY=off go -C reference/mihomo \
  run -mod=readonly "$unit/tests/client-options-reference.go" > "$scratch/go-client-options.json"
cmp "$unit/tests/go-client-options.json" "$scratch/go-client-options.json"
```

`negotiation::negotiate_initial` exchanges the key-method record and PUSH_REQUEST on an authenticated TLS stream, merges the assigned addresses, selects the peer's cipher and derives the initial AEAD or CBC channel. CBC uses HMAC-SHA256 by default. `negotiate_initial_with_auth` accepts a configured digest. Eight TCP and four UDP pinned loopbacks negotiate AES-192-CBC, exchange data in both directions and cover default SHA256 and explicit SHA512. The pinned Go TLS fixture verifies AES-192-GCM in both directions after segmented IPv4/IPv6 configuration and a coalesced deferred-auth notice. The same `tcp_control` test command covers both TLS versions and all four outer protection modes. The negotiated keys protect real data frames on the same TCP connection as TLS control. The pinned Go packet mux receives Rust's data frame, while Rust routes a server data frame and preserves the interleaved TLS control bytes for the next read.

## UDP control and data

`udp_control::UdpControl` drives the initial session on a connected UDP socket. It retransmits unacknowledged control messages at the pinned one-second interval and routes data packets alongside TLS control. The same control-stream test command covers four pinned UDP protection modes with TLS 1.2 or TLS 1.3. The loopback peer drops the first reset and first TLS control packet. Each run completes the push exchange and receives and authenticates data in both directions.

## Asynchronous carriers

`async_tcp_control::AsyncTcpControl` reports complete control records, data packets and peer reset events from an asynchronous TCP connection. The caller can select on reads while driving application I/O, then service pending acknowledgments. A native check cancels a read after one byte of a length prefix and then receives the full 65,535-byte packet. Eight pinned Go loopbacks use the carrier for verified TLS 1.2 or TLS 1.3 under all four protection modes, with 12 KiB transferred in each direction.

`async_udp_control::AsyncUdpControl` exposes the same events on connected datagrams. It wakes at the one-second retransmission deadline while awaiting a packet. Four pinned Go loopbacks each withhold the first reset and TLS record before transferring 12 KiB each way. Run the `async_carriers` target with the same `OPENVPN_TCP_TLS_GO_PEER` binary as `tcp_control`.

`async_client::AsyncClient` drives rustls on either carrier, exchanges key-method records, negotiates the push reply and opens the data epoch. It retains a bounded queue of packets received before negotiation completes. Pinned AEAD/TCP and CBC/UDP loopbacks send an encrypted packet before the final PUSH segment, then exchange protected application data while an interleaved TLS record remains readable. The same `async_carriers` target runs this check.

`AsyncClient::renegotiate` installs new data keys after a peer reset on the established carrier. The Go loopback starts with actual negotiated keys, preserves a final control payload from the old TLS stream, then verifies authenticated data before and after outbound promotion. TCP exercises a split token rotation. UDP drops the first soft-reset response and uses the cached token when the peer sends standalone deferred-auth metadata.

`AsyncClient::input_control` assembles authenticated TLS text received after negotiation. The live rekey case sends a split token update on the previous TLS stream, then requires the updated token in the next key-method record. Terminal control errors propagate through the same parser as the initial push exchange.

The async client saves a validated next-epoch reset that arrives during TLS negotiation. A pinned Go UDP fixture delays the final PUSH until after the reset and sends a following TLS record ahead of the delayed packet. Rust completes the initial PUSH, delivers queued data and control text, then rekeys on the same socket and exchanges packets under both data epochs.

During the initial PUSH exchange, each complete AUTH_PENDING message replaces the previous authentication deadline, measured from completion of the key-method exchange. An unfinished continuation has its own 30-second bound. With a live Go TLS peer, the client succeeds after a longer timeout, fails at a shortened timeout, and stops immediately on a zero timeout.

During rekey, the handshake deadline applies to TLS and key-method exchange. A continued PUSH can use the retiring key's remaining transition window, subject to the server's authentication deadline. The pinned Go fixture delays a final segment for one second after the first segment. The exchange completes with a 650 ms handshake budget and a four-second key transition, then transfers data with both keys.

## Data channel compression framing and ping

`NegotiationOptions::comp_lzo` enables the `comp-lzo` data framing. `Negotiated::encrypt_packet` sends `0xfa` with the original IP bytes. `Negotiated::decrypt_packet` authenticates the record before removing the header or decoding a `0x66` LZO1X block. The decoder caps output at the maximum ordinary IPv6 packet length and reuses its scratch buffer. [Rust LZO decoder](https://docs.rs/lzo/0.1.4/lzo/fn.decompress_into.html)

`Negotiated::encrypt_ping` sends an unframed ping. The receive path recognizes it before processing compression flags. The pinned Go TLS fixture verifies pings in both directions, an uncompressed Rust packet, and a compressed 900-byte Go payload over AEAD/TCP and CBC/UDP. The `tcp_control` command above runs both cases.

## Data-key transition

`DataEpochs` keeps two data keys during a transition. The retiring key continues encrypting traffic until a packet authenticates on the new key, the 60-second selection window elapses, or retirement takes effect. Both windows begin when the peer's soft reset is accepted. If the retirement deadline passes before the next key is installed, encryption reports `WouldBlock` and incoming packets fail admission.

The pinned Go overlay records 28 observations across AEAD and CBC. It checks a quiet retiring channel, authenticated promotion, deadline-based promotion, dropping a two-epochs-old key and restoring traffic after an expired transition.

```sh
unit="$PWD/rust/units/openvpn-framing-rs"
mkdir -p "$PWD/target/mahoro-parity-tmp"
scratch=$(mktemp -d "$PWD/target/mahoro-parity-tmp/openvpn-epochs.XXXXXX")
python3 - "$PWD/reference/mihomo/transport/openvpn/mahoro_data_epochs_test.go" \
  "$unit/tests/data-epochs-reference_test.go" "$scratch/data-epochs-overlay.json" <<'PYCODE'
import json, sys
from pathlib import Path
virtual, fixture, output = sys.argv[1:]
Path(output).write_text(json.dumps({"Replace": {virtual: fixture}}))
PYCODE
TMPDIR="$scratch" GOTMPDIR="$scratch" GOWORK=off GOPROXY=off GOSUMDB=off go -C reference/mihomo \
  test -mod=readonly -overlay "$scratch/data-epochs-overlay.json" ./transport/openvpn \
  -run '^TestMahoroDataEpochsReference$' -count=1 -v > "$scratch/data-epochs.log"
sed -n '/^GO_DATA_EPOCHS_BEGIN$/,/^GO_DATA_EPOCHS_END$/{ /^GO_DATA_EPOCHS_/d; p; }' \
  "$scratch/data-epochs.log" > "$scratch/go-data-epochs.tsv"
cmp "$unit/tests/go-data-epochs.tsv" "$scratch/go-data-epochs.tsv"
```

## TLS handshake after a soft reset

`TcpControl` and `UdpControl` expose the next authenticated peer reset while retaining the previous TLS bytes for the caller to drain. Responding adopts the next control epoch on the same socket, and the caller can start a fresh TLS client. Eight pinned TCP cases cover all four protection modes with TLS 1.2 and TLS 1.3. The UDP case drops the first client soft-reset response and receives its retransmission. Both transports verify hostname and certificate trust and exchange 4 KiB in each direction on the fresh TLS connection. The `tcp_control` command above runs these checks. The same fixture now exchanges fresh key-method records, verifies cached credentials, and delivers retiring and new data epochs over that connection. TCP receives a split token update with unchanged addressing. UDP receives standalone deferred-auth metadata and keeps the previous token. The Go peer verifies AEAD/TCP and CBC/UDP data both before and after the authenticated new-epoch packet activates outbound key selection.
