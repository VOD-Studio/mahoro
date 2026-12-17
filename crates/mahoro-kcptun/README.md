# Kcptun configuration and KCP stream

This standalone prerequisite implements `transport/kcptun.Config.FillDefaults` value normalization and the 24-byte little-endian KCP segment used by the pinned Mihomo transport. Its codec borrows the segment payload and reads or appends one segment at a time, including when several segments share a datagram.

The pinned Mihomo Go probe evaluates eight configuration profiles and exchanges real `kcp-go` segments between two in-memory endpoints. Seven datagrams cover bidirectional binary data, ACKs, a filled receive window, a window request, and a window advertisement coalesced with a data segment. Each Rust decoder result is checked field by field and each Rust encoder result is checked against the complete Go datagram. The probe checks that the Go peers read back the sent payloads and that both finish with empty send queues. Timestamps come from the Go monotonic clock.

Run the checked-in vectors from the repository root, or set `KCPTUN_GO_VECTORS` to regenerate the differential against the local pinned source. The live command assumes that the pinned Go dependencies are already cached.

```sh
scratch_parent="$PWD/target/mahoro-parity-tmp"
mkdir -p "$scratch_parent"
scratch=$(mktemp -d "$scratch_parent/kcptun-wire.XXXXXX")
TMPDIR="$scratch" GOTMPDIR="$scratch" GOPROXY=off go -C reference/mihomo \
  run -mod=readonly "$PWD/crates/mahoro-kcptun/tests/reference.go" > "$scratch/vectors.json"
KCPTUN_GO_VECTORS="$scratch/vectors.json" TMPDIR="$scratch" CARGO_TARGET_DIR="$scratch/rust-target" \
  cargo test --offline --manifest-path crates/mahoro-kcptun/Cargo.toml
```

## Plain KCP stream milestone

The native session exchanges ordered bytes through standard KCP with MTU packing, bounded windows, and cumulative and selective acknowledgments. `Session::input` and `Session::flush` use the same monotonic millisecond clock. Incoming ACKs update the smoothed RTT and retransmission timeout. A later ACK can trigger fast retransmission at the configured threshold or an early resend on a flush with no new data.

Named adapters apply the pinned `WndSize` conversion before limiting the send queue to 65,535 segments. Positive settings narrow to their low 32 bits, including zero at 2³². Negative settings leave the initial 32-segment window in place. A literal zero is filled from Kcptun defaults before this step. The send flight also respects the peer's 16-bit advertised window. A pinned differential configures 65,536 locally, advertises three free slots, and verifies that Go and Rust both send three of five queued segments.

The standalone `PacketSession::new_with_receive_window` and the named adapters preserve a 32-bit local receive window. Both queues allocate on arrival. The ring grows by at most ten percent per resize above 1,024 slots. A native test fills and drains 65,541 slots with an early out-of-order final segment. The pinned comparison checks eight window sizes through 2³¹ and 72 sequence comparisons around the signed half-space and integer conversion boundaries, including the pinned rejection of an initial zero sequence above 2³¹. Above 65,535 slots, the receive path bounds each decoded KCP datagram at 1500 bytes. The advertised credit uses the low 16 bits of the free readable slots. The pinned and Rust engines buffer the second of two 40-byte segments until the first arrives, deliver both in order, and agree on credit at every step. At 65,536 the empty queue advertises zero. At 65,537 the wire credit moves from one to zero when exactly one readable segment is held. The next peer probe reopens the credit after that segment is read. A pinned AES-128-GCM loopback also verifies 211 bytes each way at 65,537 with default 10+3 FEC.

The caller drives periodic full flushes and uses the input result for immediate flushes. Cumulative acknowledgment progress and qualifying fast ACKs request a full flush. An MTU of queued ACKs or `acknodelay` requests an ACK-only flush. That mode emits ACK and window control frames and stages data in the send window. The following full flush transmits staged data and starts its resend timer. The in-memory test checks the exact queue threshold and resend deadline. The pinned Go loopback sends `peer-first`, receives a Rust ACK-only datagram, and echoes `queued` after the separate Rust full flush.

The local pinned Go `UDPSession` transfers 5,918 bytes in each direction with a 128-byte MTU under six profiles. They cover clean delivery, congestion control on both peers, the initial 200 ms timeout, fast retransmission after two distinct later ACKs, and adaptive timeouts after both an immediate Go ACK and a Go ACK held for 45 ms before delivery to Rust. The Go peer uses `ServeConn(nil, 0, 0, ...)` on loopback, below the Mihomo config defaults that supply FEC shard counts. In-memory tests pin RTT smoothing, no-delay backoff, early resend, out-of-order delivery, partial reads, duplicate suppression, and window reopening. The retransmission estimator follows the pinned Go source. [MIT notice](LICENSE-kcp-go)

The zero-window timer emits the first probe after 500 ms, increases each later interval by 50% up to 120 seconds, and resets when a flush observes a positive window. The deterministic test covers every interval through the cap and a wrap of the millisecond clock. A one-segment Go loopback peer also answers an initial probe while full. After it drains that window, the fixture withholds its unsolicited reopen message. The next probe obtains a positive advertisement and releases the queued Rust payload. The dead-link tests verify the flag on the twentieth transmission, the twenty-first transmission, and later acknowledged transfers. The pinned Go peer uses an in-memory exchange and reads the private scalar flag because its public API has no getter. Rust exposes the same latched state through `Session::is_dead_link`.

`Session::set_congestion_control(true)` enables the additional congestion window. The default continues to use the configured send and peer receive windows. Rust and the pinned Go engine produce the same `1, 2, 2, 2, 4` bursts as cumulative ACKs drive slow start and congestion avoidance. A timeout restarts at one and the next ACK allows two sends. With a fast-resend threshold of one, reordering shrinks a four-segment window to three, leaving one new send after the receiver acknowledges the repaired gap. The Rust test also disables congestion control during that flight and verifies that the flow-control windows again set the send limit.

```sh
scratch_parent="$PWD/target/mahoro-parity-tmp"
mkdir -p "$scratch_parent"
scratch=$(mktemp -d "$scratch_parent/kcptun-session.XXXXXX")
TMPDIR="$scratch" GOTMPDIR="$scratch" GOPROXY=off go -C reference/mihomo build -mod=readonly \
  -o "$scratch/session-peer" "$PWD/crates/mahoro-kcptun/tests/session-peer.go"
KCPTUN_GO_SESSION_PEER="$scratch/session-peer" TMPDIR="$scratch" CARGO_TARGET_DIR="$scratch/rust-target" \
  cargo test --offline --manifest-path crates/mahoro-kcptun/Cargo.toml --test session -- --include-ignored
```

- The MIT-licensed Go reference uses stream mode, accepts one-segment receive windows, and starts zero-window probes at 500 ms. [Go reference](https://github.com/MetaCubeX/kcp-go)
- The MIT-licensed `kcp` crate has stream-mode and caller-provided time APIs. Version 0.6.0 starts probes at 7 seconds and applies a receive-window floor of 128 segments. [License](https://docs.rs/crate/kcp/0.6.0/source/LICENSE), [0.6.0 source](https://docs.rs/crate/kcp/0.6.0/source/src/kcp.rs)
- The MIT-licensed `kcp-core` crate is a synchronous Rust engine that reads its own monotonic clock. Its companion async layer uses the `tokio_kcp` convention of initially sending conversation zero. [Manifest](https://raw.githubusercontent.com/leihuxi/rust-kcp/main/kcp-core/Cargo.toml), [engine](https://raw.githubusercontent.com/leihuxi/rust-kcp/main/kcp-core/src/engine.rs)
- The original MIT-licensed C engine would bring a C toolchain and an FFI boundary. [Upstream KCP](https://github.com/skywind3000/kcp)

Reusing a crate could reduce protocol maintenance, with timing and window behavior requiring pinned-reference verification. The native session uses the existing wire codec and needs no additional dependencies. Maintaining it in this repository requires extending the state-machine differential alongside the supported behavior.

## Plaintext UDP envelopes

The pinned `crypt: null` setting carries the standard KCP datagram directly. `crypt: none` uses the identity block and prefixes every datagram with a random 16-byte nonce and a 4-byte little-endian IEEE CRC32 over the KCP datagram. Both modes carry plaintext. The CRC lets the receiver detect accidental corruption. The outer MTU caps at 1500 bytes, and `none` reserves 20 bytes of that budget for its envelope.

The Go probe generates captures with `Config.NewBlock` and the pinned `kcp-go` UDP session. Six capture profiles exercise both plaintext modes, small writes, segmentation under a 128-byte MTU, and the 1500-byte cap. The Rust differential compares all wire bytes after substituting the captured nonce for its freshly generated nonce. The live echo also verifies that Go and Rust exchange 5,918 bytes per direction in each mode. These probes set the FEC shard counts directly to zero below the Mihomo config defaults.

## CFB UDP envelopes

Kcptun derives 32 bytes with PBKDF2-HMAC-SHA1, using the `kcp-go` salt and 4,096 rounds. The default `aes` setting uses the full key. `aes-128` and `aes-192` use its first 16 and 24 bytes, respectively. All three modes use CFB128 with the pinned initial vector, a 16-byte random prefix, and a little-endian IEEE CRC32. In FEC sessions, each data and parity shard receives its own prefix, checksum, and encryption after the Reed–Solomon encoding step. The envelope reserves 20 bytes of the UDP MTU. On receive, decryption and checksum verification happen before KCP or FEC decoding.

The Go packet probe uses a synthetic fixture passphrase and leaves `Crypt` empty for the default AES cases. Nine encrypted capture profiles exercise the same payload sizes and MTUs as the plaintext profiles. Rust checks the decoded segments and reproduces each Go UDP payload using its captured nonce. For each AES mode, live standalone sessions exchange 497 bytes per direction without FEC and 2,393 bytes per direction with the default 10+3 FEC ratio. The FEC fixture decodes parity packets sent by both peers.

The `twofish` selector uses the full 32-byte derived key and shares the CFB128 framing, IV, checksum and 20-byte overhead. Rust reproduces six pinned Go packets and exchanges the same payload sizes without FEC and with default 10+3 FEC.

The `3des` selector uses a 24-byte EDE3 key and the first eight bytes of the same IV for CFB64. It shares the checksum and 20-byte overhead. The same capture and transfer profiles pass with pinned Go.

The `cast5` selector uses the first 16 bytes of the derived key with the same CFB64 IV, checksum, and overhead. Six pinned Go payloads and the two live transfer profiles pass.

The `blowfish` selector uses all 32 derived bytes as its key with the same CFB64 IV, checksum, and overhead. The six captures and both live profiles pass with pinned Go.

The `xtea` selector uses the first 16 derived bytes and the pinned Go big-endian key and block words with the same CFB64 envelope. Six captures and both live profiles pass with pinned Go.

The `tea` selector uses the first 16 derived bytes and eight TEA cycles on big-endian words with the same CFB64 envelope. Six captures and both live profiles pass with pinned Go. [Wheeler and Needham's TEA specification](https://www.cl.cam.ac.uk/ftp/papers/djw-rmn/djw-rmn-tea.html)

## AES-128-GCM UDP envelope

The `aes-128-gcm` selector uses the first 16 bytes of the same PBKDF2 derivation as the CFB modes. Each UDP payload begins with a random 12-byte nonce followed by the sealed KCP or FEC data and a 16-byte authentication tag. The envelope reserves 28 bytes of UDP MTU. The GCM operation uses empty associated data and the receiver authenticates each packet before handing it to KCP or FEC.

The pinned Go fixture captures six sealed payloads across a small write, segmentation at a 128-byte UDP MTU, and the 1500-byte cap. Rust opens and re-encodes every payload byte for byte using the captured fixture nonces. Ordinary live Go/Rust sessions exchange 497 bytes per direction without FEC and 2,393 bytes per direction with 10+3 FEC, including authenticated parity in both directions.

Named Kcptun uses a 1350-byte configured default and caps oversized UDP payload limits at 1500 bytes. A rejected configured size retains the pinned carrier's 1400-byte constructor limit. The minimum includes 50 bytes of KCP capacity and the selected envelope and FEC headers. For AES-128-GCM it is 86 bytes with FEC and 78 bytes without FEC. The named loopback relay measures both peers' actual datagram sizes alongside exact TCP and UDP-over-TCP traffic. Standalone `PacketSession::new` validates the MTU passed directly by its caller.

## Salsa20 UDP envelope

The `salsa20` selector uses all 32 bytes of the same PBKDF2 derivation. Each packet carries an 8-byte clear nonce and encrypts the remaining 8-byte random prefix, the little-endian IEEE CRC32, and the KCP or FEC datagram. The envelope reserves 20 bytes of UDP MTU and uses the CRC to check decoded data.

Rust reproduces all six captured Go payloads using their fixture nonces. The live packet gate exchanges 497 bytes per direction without FEC and 2,393 bytes per direction with 10+3 FEC, including parity sent by both peers.

## XOR UDP envelope

The explicit `xor` selector derives a 1500-byte mask with a second PBKDF2-HMAC-SHA1 pass over the Kcptun key. It applies the mask to the whole UDP payload, including the nonce and CRC32. The envelope reserves the same 20 bytes. Rust reproduces six pinned Go datagrams and exchanges the same streams with and without 10+3 FEC.

```sh
scratch_parent="$PWD/target/mahoro-parity-tmp"
mkdir -p "$scratch_parent"
scratch=$(mktemp -d "$scratch_parent/kcptun-packet.XXXXXX")
TMPDIR="$scratch" GOTMPDIR="$scratch" GOPROXY=off go -C reference/mihomo build -mod=readonly \
  -o "$scratch/packet-peer" "$PWD/crates/mahoro-kcptun/tests/packet-peer.go"
"$scratch/packet-peer" > "$scratch/packet-vectors.json"
KCPTUN_GO_PACKET_VECTORS="$scratch/packet-vectors.json" KCPTUN_GO_PACKET_PEER="$scratch/packet-peer" \
  TMPDIR="$scratch" CARGO_TARGET_DIR="$scratch/rust-target" \
  cargo test --offline --manifest-path crates/mahoro-kcptun/Cargo.toml \
  --lib --test packet -- --include-ignored
```

## Standard FEC groups

The FEC header contains a little-endian 32-bit sequence and 16-bit type. Type `0x00f1` carries a little-endian 16-bit size followed by the KCP datagram. The size includes its own two bytes. Type `0x00f2` carries the Reed–Solomon parity of those size-prefixed datagrams, padded with zeros to the longest shard in the group. The encoder caps the FEC datagram at 1500 bytes and uses the same GF(256) Vandermonde matrix as the pinned Go dependency.

The committed vectors capture four pinned Go groups across 3+2 and the default 10+3 configurations, including consecutive groups, unequal shard lengths, and 1500-byte datagrams. The Rust differential recreates all 28 data and parity packets and reconstructs each of the 19 data positions in isolation. The loopback probe also sends a Rust-generated 3+2 group to pinned Go, both complete and with the middle data shard withheld. Go's recovery counter verifies one FEC recovery in the loss case, and Rust receives the exact echo without resending its KCP data. Fresh captures carry the Go session's monotonic timestamps.

The fixed-ratio receive tracker passes each original data datagram to its caller immediately, counts unique shards within each aligned group, and returns only datagrams absent from the group when it reaches quorum. Pending groups cover the newest sequence and the previous three group positions using the reference's wrapping sequence comparison. Completing a group frees its stored packets. A later arrival can start a fresh pending group at the same position, letting KCP suppress duplicate stream bytes. The differential interleaves groups from the Go captures, checks duplicates, expiry and sequence wrap, and verifies the Go loopback echoes the first original before quorum and recovers the one missing datagram across two reordered groups.

`PacketSession::enable_receive_fec_adaptation` opts a carrier into the pinned receiver's ratio detection. A carrier with send FEC disabled waits for a received FEC datagram and starts its decoder at 1+1. Each peer keeps its configured outgoing ratio or its unwrapped KCP sending format. The receiver retains up to 258 recent shard kinds ordered by sequence number and looks for complete contiguous data and parity runs after a shard arrives in a slot for the other kind. A ratio change clears pending groups and buffering resumes with the next packet. Original KCP data continues to arrive during detection. Fixed-ratio callers keep their existing receive path.

The pinned Go differential generates four ordinary 3+2 groups in 20 authenticated AES-128-GCM datagrams and withholds a single original from the third group. A real pinned Go UDP receiver starts at 10+3, records one FEC recovery, and delivers the exact 765-byte stream. Adaptive Rust carriers starting at 10+3 or creating the decoder on demand consume that same sealed trace and deliver the recovered bytes when the group's first parity arrives. A fixed 10+3 Rust carrier on the same trace delivers the uninterrupted original prefix. The lazy receive case also checks that its ACKs and application data omit FEC headers. The named Shadowsocks fixture uses this asymmetric configuration with both pinned Go and Rust endpoints and observes recovery before it lets the original's retransmission through.

`Sender::push` emits the original shard on every call and keeps its bytes for parity. On group completion, it emits parity if the gap between the last two arrivals is under 500 ms. A longer or equal gap suppresses parity and still reserves its sequence slots. A long gap earlier in the group leaves its data available for parity. Tests verify 499, 500 and 501 ms boundaries, aligned sequence wrap with and without parity, and the first-send behavior for one data shard. A pinned Go UDP probe verifies the two different gap positions with ordinary acknowledgments between sends. The complete and one-loss loopback cases use the incremental Rust sender.

`Session::input` consumes original KCP datagrams. `Session::input_recovered` retains the remote window and RTT estimate from original traffic while processing data, cumulative and selective ACKs, and fast retransmission normally. A pinned Go in-memory exchange confirms those differences. The Rust timer test derives a 120 ms timeout from an ordinary ACK and retains the initial 200 ms timeout when the same ACK arrives through FEC. The composed loopback fixture withholds an original data shard in each direction and verifies that the Rust and Go receivers reconstruct the missing data and deliver the exact 209-byte echo.

```sh
scratch_parent="$PWD/target/mahoro-parity-tmp"
mkdir -p "$scratch_parent"
scratch=$(mktemp -d "$scratch_parent/kcptun-fec.XXXXXX")
TMPDIR="$scratch" GOTMPDIR="$scratch" GOPROXY=off go -C reference/mihomo build -mod=readonly \
  -o "$scratch/fec-peer" "$PWD/crates/mahoro-kcptun/tests/fec-peer.go"
"$scratch/fec-peer" > "$scratch/fec-vectors.json"
KCPTUN_GO_FEC_VECTORS="$scratch/fec-vectors.json" KCPTUN_GO_FEC_PEER="$scratch/fec-peer" \
  TMPDIR="$scratch" CARGO_TARGET_DIR="$scratch/rust-target" \
  cargo test --offline --manifest-path crates/mahoro-kcptun/Cargo.toml --test fec -- --include-ignored
```

## Wide FEC sender

`fec::Sender` uses the Go-compatible GF(256) matrix through 256 total shards and Leopard GF(2¹⁶) for larger groups through 65,536 total shards. Each original is sent immediately. The sender reserves parity sequence slots if the largest size-prefixed body is not a multiple of 64 bytes or the final gap reaches 500 ms. Named adapters disable outgoing FEC above 65,536 total shards, matching the pinned Reed–Solomon constructor's rejection. The MTU calculation then omits the eight FEC bytes.

The wide encoder folds original packets into inverse transform chunks using `reed-solomon-simd`. Each chunk holds the parity count rounded up to a power of two. The carrier retains one current chunk and one running sum. A final transform yields the parity bytes. For 65,532 originals and four parity shards at a 1,500-byte MTU this uses at most eight 1,472-byte working rows. Ratios whose padded parity and data counts exceed the 65,536-element field retain the FEC headers and reserve the sequence slots without generating parity. The pinned code indexes outside its transform table on aligned groups with this geometry.

A direct Go comparison checks 2,298,432 parity bytes from six profiles, including 65,535+1, 65,532+4 and 32,768+32,768. A separate test compares the streaming implementation with the full-buffer encoder across changing widths, skipped groups and non-continuous input.

The UDP driver expands the next FEC group only when the endpoint has consumed the previous one. It emits wide parity packets directly from the transform buffer. A single-chunk group uses its actual shard width for that transform. In the 1+32,768 test, the first 64 wire packets consume two of 32 original datagrams, leaving the other 30 unexpanded. The paced path reports completion after the last batch, including parity. The synchronous packet API still returns all requested packets.

An AES-128-GCM UDP loopback captures two complete 254+3 groups each with 128-byte and 129-byte codewords. The pinned Go session emits six parity packets with 128-byte codewords and skips the reserved parity slots with 129-byte codewords. A separate 252+5 replay with 64-byte codewords emits ten parity packets. Rust reproduces every observed parity byte and checks the next data sequence after both groups. The Go peers echo the original bytes and report zero shard recovery for these profiles. The 1022+3 and 2045+3 replays also match six parity shards each with 64-byte codewords. The 1022+3 profile reserves parity slots when the codeword is 65 bytes. The standalone wrap test verifies both outcomes at the sequence limit.

A wide `PacketSession` starts receive ratio detection at 1+1 when the first FEC datagram arrives, matching the pinned Go receiver. The original KCP datagrams still reach the application's byte stream. Both peers exchange 52,118 exact bytes through the real UDP listener and connected stream in each endpoint role. Both emit parity and the pinned receiver reports zero wide parity recovery. The asymmetric regression also checks a wide sender receiving a 3+2 stream with one missing original. Its receiver recovers the same bytes as pinned Go while its outgoing acknowledgments stay wrapped as wide-profile data shards.

Named Shadowsocks profiles compare aligned and unaligned groups of 254+3, 1022+3 and 2045+3. The 2045+3 tests include 1,442 and 1,500-byte packets and a request for MTU 85 that retains the 1,400-byte constructor setting. The 3+1024 test reserves parity when no aligned body fits. Both roles exchange authenticated TCP and UDP-over-TCP with 65,535+1 and use ordinary KCP at MTUs 78 and 82 above the total shard limit. [Named replay](../../tests/parity/shadowsocks-kcptun-wide-fec-parity.py)

Run with the pinned Go dependencies cached.

```sh
scratch=$(mktemp -d "${TMPDIR:-/tmp}/kcptun-wide-fec.XXXXXX")
TMPDIR="$scratch" GOTMPDIR="$scratch" GOPROXY=off go -C reference/mihomo build -mod=readonly \
  -o "$scratch/wide-fec-peer" "$PWD/crates/mahoro-kcptun/tests/wide-fec-peer.go"
KCPTUN_GO_WIDE_FEC_PEER="$scratch/wide-fec-peer" TMPDIR="$scratch" CARGO_TARGET_DIR="$scratch/rust-target" \
  cargo test --offline --manifest-path crates/mahoro-kcptun/Cargo.toml --test wide_fec -- --include-ignored
```

## Standalone packet stream

`carrier::PacketSession` combines the standard KCP session, a packet envelope, and an optional fixed FEC ratio. It accepts the existing `PlaintextEnvelope` directly. Derive a `PacketEnvelope` from the default-filled Kcptun config's `crypt` and `key`. The carrier caps the UDP MTU at 1500 bytes and reserves both outer headers before allocating KCP segment space. The caller supplies one monotonic millisecond clock to `input` and `flush`, sends the returned packets in order, and calls `write` and `read` to exchange stream bytes. For each incoming packet, the session flushes output from the original KCP datagram before processing any datagrams recovered from the same FEC group.

The packet gate also checks the combined full-size MTU, exact output ordering for an original ACK followed by a recovered ACK and parity, and twenty-nine local pinned Go transfers. They cover every selector in the pinned Kcptun config with FEC both disabled and enabled, plus one missing data shard in each direction under `none` with FEC. The Go counter and Rust echo verify the loss case.

## Connected UDP byte stream

`udp::KcpStream::start` takes ownership of a connected Tokio UDP socket and a configured `PacketSession`. It exposes `AsyncRead` and `AsyncWrite`, with a 64 KiB application buffer and up to 8 KiB of staged data in each direction in addition to KCP's windows. A full application read buffer leaves the UDP input and the KCP timer active. The update interval defaults to 30 ms. The caller can set a receive-idle timeout, renewed by valid peer datagrams. Terminal errors reach pending byte-stream operations and release the socket.

`flush` waits for the first UDP transmission of every written byte. Write shutdown waits for acknowledgment and leaves the receive half open. The KCP packet stream has no FIN. Drop cancels the UDP driver, so callers that need acknowledged delivery use write shutdown before dropping the stream.

The native UDP gate checks a withheld initial datagram and its retransmission, delivery after write shutdown, completion of a flush immediately followed by drop, reverse-direction transfer while the application read buffer is full, the idle error, and socket release. The pinned Go Kcptun server also echoes 497-byte and 196,627-byte payloads through the connected Rust carrier and SMUX v1. One profile uses default AES, 10+3 FEC, and Snappy. A second profile uses AES with FEC and compression disabled. [Pinned Go replay](../kcptun-smux-check/README.md)

`UdpStreamOptions::send_rate_bytes_per_second` enables per-carrier pacing. The default value of zero leaves pacing disabled. The token bucket starts with 96,000 bytes of credit, the pinned Go allowance for 64 maximum-size UDP datagrams. It charges complete UDP payloads, including packet protection, FEC, ACKs, and retransmissions. Each Rust flush is released in batches of up to 64 datagrams. The refill uses the monotonic clock and rounds a wait up to a whole nanosecond before the Tokio timer schedules the send. Batch boundaries depend on when each engine produces its packets.

Receive processing continues while the transmit queue waits for credit. A full 32-batch queue backpressures its producer, and dropping the stream cancels queued sends. Flush still waits for the actual UDP writes. The live test exchanges 147,456 bytes with the pinned Go KCP implementation using AES and 10+3 FEC. Each implementation applies 192,000 bytes per second in turn. The test also captures the Rust UDP byte budget and receives the first echo while the larger write is pending.

```sh
scratch_parent="$PWD/target/mahoro-parity-tmp"
mkdir -p "$scratch_parent"
scratch=$(mktemp -d "$scratch_parent/kcptun-udp.XXXXXX")
TMPDIR="$scratch" CARGO_TARGET_DIR="$scratch/rust-target" \
  cargo test --offline --manifest-path crates/mahoro-kcptun/Cargo.toml --test udp
TMPDIR="$scratch" GOTMPDIR="$scratch" GOPROXY=off go -C reference/mihomo build -mod=readonly \
  -o "$scratch/pacing-peer" "$PWD/crates/mahoro-kcptun/tests/pacing-peer.go"
KCPTUN_GO_PACING_PEER="$scratch/pacing-peer" TMPDIR="$scratch" CARGO_TARGET_DIR="$scratch/rust-target" \
  cargo test --offline --manifest-path crates/mahoro-kcptun/Cargo.toml --test udp -- --include-ignored
```

## Shared UDP listener

`udp::KcpListener::start` takes ownership of an unconnected Tokio UDP socket, a packet envelope, a session factory, and an active-session limit. Each accepted carrier uses the same byte-stream driver as `KcpStream::start`. The listener decrypts each datagram before dispatch and keeps a 128-entry accept backlog and a 128-datagram inbox per carrier. An exhausted queue drops the datagram so standard KCP retransmission can retry it.

The listener keeps one conversation per UDP source address. Standard KCP and FEC data carry the conversation ID. Parity joins an existing route. A different conversation can replace the current one at an occupied address with a sequence-zero packet. Driver exit frees that address and the occupied session slot. `close` waits for accepted drivers to stop and for the socket to be released. Dropping the listener cancels all of its drivers.

The local gate checks same-address restart with reordered data, parity arriving before a first data shard, idle slot release, and socket cleanup while application code retains a stream. The pinned Go gate opens two simultaneous real Kcptun clients on one listener with default AES, 10+3 FEC, and Snappy. A third waits at the session limit and connects after the first carrier closes. Each client sends 497 and 196,627 bytes and checks the exact echo. [Pinned Go replay](../kcptun-smux-check/README.md)

```sh
scratch_parent="$PWD/target/mahoro-parity-tmp"
mkdir -p "$scratch_parent"
scratch=$(mktemp -d "$scratch_parent/kcptun-listener.XXXXXX")
TMPDIR="$scratch" CARGO_TARGET_DIR="$scratch/rust-target" \
  cargo test --offline --manifest-path crates/mahoro-kcptun/Cargo.toml --test listener
```

The pinned Mihomo Kcptun client and server use stream mode. They do not register the underlying kcp-go library's out-of-band callback.
