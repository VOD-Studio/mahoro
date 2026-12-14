# Mieru session framing

This standalone crate implements the SOCKS request/reply header and UDP stream envelope used inside authenticated Mieru sessions. Callers can pass the encoded address from Mahoro’s `SocksAddr` and use the same codec to parse the remaining address. The decoder borrows its input so the session can retain a partially buffered frame.

The fixtures come from the Mieru module pinned by Mihomo, `github.com/enfein/mieru/v3 v3.39.0`. The Go probe runs the real `apis/model` and `apis/common` encoders in memory. It covers IPv4, IPv6, domain addresses, CONNECT, UDP ASSOCIATE, the listener’s synthetic success reply, and concatenated UDP frames with empty or binary application data. Cargo tests check the same bytes and incremental decoding at every boundary in the recorded UDP frames.

Run from the repository root using the pinned reference checkout and cached Go modules.

```sh
unit_root="$PWD/rust/units/mieru-framing-rs"
unit_scratch="$PWD/target/mahoro-parity-tmp/mieru-framing"
mkdir -p "$unit_scratch/tmp"
export TMPDIR="$unit_scratch/tmp"
(cd reference/mihomo && GOWORK=off GOPROXY=off GOSUMDB=off go run -mod=readonly "$unit_root/oracle.go") \
  > "$unit_scratch/go-wire.txt"
cmp "$unit_root/go-wire.txt" "$unit_scratch/go-wire.txt"
cargo test --offline --manifest-path "$unit_root/Cargo.toml" --target-dir "$unit_scratch/target"
```

## TCP segment metadata

`tcp_metadata` encodes and decodes the 32-byte plaintext header for opening and closing sessions and for ordinary data in both directions. It preserves the sequence, acknowledgement, window, fragment, payload length and padding fields. The caller supplies the Unix minute and handles encryption, authenticated transport and session transitions.

The second oracle emits seven metadata records using the pinned `pkg/protocol` Go encoders and checks native Go decoding with a live clock before fixing the recorded minute. It also verifies one authenticated TCP session over loopback with multiplexing off. This Go session is a reference check. The Rust check decodes and re-encodes the plaintext metadata.

Run these commands from the repository root. The Go module copy gives the test access to the package-private codec without changing the module cache or reference checkout. The module cache is read-only, so the setup makes the whole copy writable; otherwise `cargo clean` cannot remove the scratch directory.

```sh
unit_root="$PWD/rust/units/mieru-framing-rs"
scratch_parent="$PWD/target/mahoro-parity-tmp"
mkdir -p "$scratch_parent"
scratch=$(mktemp -d "$scratch_parent/mieru-tcp-metadata.XXXXXX")
mkdir -p "$scratch/tmp" "$scratch/reference"
export TMPDIR="$scratch/tmp" GOTMPDIR="$scratch/tmp" GOWORK=off GOPROXY=off GOSUMDB=off
module=$(cd reference/mihomo && go list -m -mod=readonly -f '{{.Dir}}' github.com/enfein/mieru/v3)
cp -R "$module/." "$scratch/reference/"
chmod -R u+w "$scratch/reference"
cp "$unit_root/tests/reference_metadata_test.go" "$scratch/reference/pkg/protocol/mahoro_reference_metadata_test.go"
cp reference/mihomo/go.mod "$scratch/mihomo.mod"
cp reference/mihomo/go.sum "$scratch/mihomo.sum"
(cd reference/mihomo &&
    go mod edit -modfile "$scratch/mihomo.mod" -replace "github.com/enfein/mieru/v3=$scratch/reference" &&
    go test -mod=readonly -modfile "$scratch/mihomo.mod" -count=1 -timeout 15s -v \
      -run '^TestMahoroMieru(TCPMetadata|SingleTCPSession)$' github.com/enfein/mieru/v3/pkg/protocol) \
    > "$scratch/oracle.log"
sed -n 's/^TCP_METADATA //p' "$scratch/oracle.log" > "$scratch/go-tcp-metadata.txt"
cmp "$unit_root/go-tcp-metadata.txt" "$scratch/go-tcp-metadata.txt"
cargo test --offline --manifest-path "$unit_root/Cargo.toml" --target-dir "$scratch/target"
```

## Encrypted TCP carrier

`tcp_carrier` encodes and incrementally decodes ordinary encrypted TCP records for one configured account. The directions keep independent nonces, and the server response uses the authenticated initial key across epoch changes. The codec uses the authenticated lengths to read variable padding and optional payloads. Its caller owns replay admission and logical session transitions.

Seven fixed-clock transcripts from pinned Go cover the three adjacent key epochs just before and at rollover, the reply using the earlier key, exact lengths, and every split point in the recorded records. The live loopback test uses Go’s `StreamUnderlay` in both protocol roles and all three key epochs. Each carrier exchanges a CONNECT request and success reply, 21 KiB of binary data in each direction, and close records. These are carrier records with ordinary application payloads. The separate Go session test above covers the reference session layer.

Use the scratch module setup in the TCP metadata instructions above, then run these commands from the repository root.

```sh
cp "$unit_root/tests/reference_carrier_cipher_test.go" "$scratch/reference/pkg/cipher/mahoro_reference_cipher_test.go"
cp "$unit_root/tests/reference_carrier_test.go" "$scratch/reference/pkg/protocol/mahoro_reference_carrier_test.go"
cargo build --offline --manifest-path "$unit_root/Cargo.toml" --target-dir "$scratch/target" --example carrier_peer
export MAHORO_MIERU_CARRIER_PEER="$scratch/target/debug/examples/carrier_peer"
(cd reference/mihomo &&
    go test -mod=readonly -modfile "$scratch/mihomo.mod" -count=1 -timeout 35s -v \
      -run '^TestMahoroMieruTCP(Carrier|CipherVectors)$' \
      github.com/enfein/mieru/v3/pkg/cipher github.com/enfein/mieru/v3/pkg/protocol) \
    > "$scratch/carrier-oracle.log"
sed -n 's/^TCP_CIPHER //p' "$scratch/carrier-oracle.log" > "$scratch/go-tcp-carrier.txt"
cmp "$unit_root/go-tcp-carrier.txt" "$scratch/go-tcp-carrier.txt"
cargo fmt --manifest-path "$unit_root/Cargo.toml" -- --check
cargo clippy --offline --manifest-path "$unit_root/Cargo.toml" --target-dir "$scratch/target" --all-targets -- -D warnings
cargo test --offline --manifest-path "$unit_root/Cargo.toml" --target-dir "$scratch/target"
```

## One authenticated TCP CONNECT session

`tcp_session::SingleSessionListener` accepts one ordinary CONNECT per TCP carrier. Share the listener across accepted TCP streams. Admission remembers the authenticated initial record's 16-byte prefix for six minutes, before sending the logical open response. The 65,536-entry cap rejects new admissions while the window is full, preserving existing unexpired entries.

The session keeps independent sequence counters, reads the CONNECT address, and hands the authenticated username and target to the caller. It sends Mihomo's application success response with the synthetic bound address `0.0.0.0:0`, then invokes the supplied connector and relays both ways. The two peers can initiate orderly logical closure. When the upstream closes, the Rust side allows bounded time for the logical exchange before closing the TCP carrier.

The pinned Go `apis/client` regression uses STANDARD with multiplexing off. It connects through the Rust listener to an IPv4 loopback echo server, observes the authenticated username and target in Rust, and verifies a server-first greeting and 128 KiB byte-for-byte in each direction. One carrier closes at the client's request and the next at the upstream's EOF. The Rust-only tests cover replay store capacity and expiry, the exact open and application reply records, and split IPv6 and domain-name CONNECT decoding with trailing application bytes.

Use the scratch module setup above, then run:

```sh
cp "$unit_root/tests/reference_session_test.go" "$scratch/reference/apis/client/mahoro_reference_session_test.go"
cargo build --offline --manifest-path "$unit_root/Cargo.toml" --target-dir "$scratch/target" --example session_listener
export MAHORO_MIERU_SESSION_PEER="$scratch/target/debug/examples/session_listener"
(cd reference/mihomo &&
    go test -mod=readonly -modfile "$scratch/mihomo.mod" -count=1 -timeout 25s -v \
      -run '^TestMahoroMieruConnectSession$' github.com/enfein/mieru/v3/apis/client) \
    > "$scratch/session-interop.log"
```

### Multiple accounts on one listener

Use `SingleSessionListener::from_accounts` to configure distinct username and password pairs. Plaintext passwords are converted to account credentials at construction. Admission tries names matching the optional peer hint first, then tries the remaining configured accounts. Only authenticated records select the account. All configured accounts share the listener's replay window across key epochs.

The Go regression uses two standard clients from the same loopback address. The Rust listener confirms the authenticated account and routes each CONNECT to its own echo port. Each client verifies its endpoint's distinct greeting and 128 KiB in both directions. The Rust-only clock test exercises both accounts with three adjacent key epochs on each side of rollover, preserves already admitted prefixes, and verifies an earlier carrier continues to use its original key. The scope is the default admission policy for plaintext credentials. Mandatory hints, source-IP caching, hashed credentials, quotas and configuration reload are separate.

Run the same listener setup above with this test selector.

```sh
(cd reference/mihomo &&
    go test -mod=readonly -modfile "$scratch/mihomo.mod" -count=1 -timeout 25s -v \
      -run '^TestMahoroMieruMultiAccountConnectSession$' github.com/enfein/mieru/v3/apis/client) \
    > "$scratch/multi-account-session-interop.log"
```

### Refused upstream route

An upstream connector failure after the synthetic SOCKS success goes through the bounded logical close. The Go client receives EOF and the Rust caller receives the original connector error. The test injects a local refusal while two authenticated accounts have active, independently routed echo sessions. Both original sessions continue to echo and the second account can open a fresh carrier.

```sh
cp "$unit_root/tests/reference_session_test.go" "$scratch/reference/apis/client/mahoro_reference_session_test.go"
cp "$unit_root/tests/reference_route_refusal_test.go" "$scratch/reference/apis/client/mahoro_reference_route_refusal_test.go"
cargo build --offline --manifest-path "$unit_root/Cargo.toml" --target-dir "$scratch/target" --example session_refusal
export MAHORO_MIERU_ROUTE_REFUSAL_PEER="$scratch/target/debug/examples/session_refusal"
(cd reference/mihomo &&
    go test -mod=readonly -modfile "$scratch/mihomo.mod" -count=1 -timeout 25s -v \
      -run '^TestMahoroMieruRouteRefusal$' github.com/enfein/mieru/v3/apis/client) \
    > "$scratch/route-refusal.log"
```

### Session dispatch on a persistent TCP carrier

`tcp_mux::ServerSessions` assigns decoded, authenticated records to logical session IDs and prepares ordinary server output with an independent send and receive sequence for each session. The carrier remains the owner of the record cipher and nonce state. Its writer sends the prepared records in allocation order. The dispatcher returns events for application handling and keeps closed entries until the caller reaps them.

The pinned Go traces run three logical sessions over one in-memory TCP carrier using the reference stream underlay and session types. A and B transfer interleaved payloads, B continues after A closes, and C opens over the existing authenticated carrier. The Rust tests preserve the decoded session IDs, metadata, order and application bytes. The outbound test compares 17 actual Go records, including distinct logical open and SOCKS success replies, data, peer-initiated close responses and a local close request. It delivers B's reciprocal controls after its local close to make the ordering reproducible.

```sh
cp "$unit_root/tests/reference_mux_trace_test.go" "$scratch/reference/pkg/protocol/mahoro_reference_mux_trace_test.go"
(cd reference/mihomo &&
    go test -mod=readonly -modfile "$scratch/mihomo.mod" -count=1 -timeout 15s -v \
      -run '^TestMahoroMieruTCPMux(Egress)?Trace$' github.com/enfein/mieru/v3/pkg/protocol) \
    > "$scratch/tcp-mux-trace-oracle.log"
sed -n 's/^TCP_MUX //p' "$scratch/tcp-mux-trace-oracle.log" > "$scratch/go-tcp-mux.txt"
sed -n -e 's/^TCP_MUX_EGRESS_INPUT /receive /p' -e 's/^TCP_MUX_EGRESS /send /p' \
    "$scratch/tcp-mux-trace-oracle.log" > "$scratch/go-tcp-mux-egress.txt"
cmp "$unit_root/go-tcp-mux.txt" "$scratch/go-tcp-mux.txt"
cmp "$unit_root/go-tcp-mux-egress.txt" "$scratch/go-tcp-mux-egress.txt"
```

### Standalone multiplex server

`SingleSessionListener::serve_multiplexed` uses the same authentication and shared replay admission as the single-session entry point. The carrier has a single writer for all encrypted output. Each CONNECT gets an independent upstream worker and a bounded input queue. A full queue pauses incoming carrier reads while queued output can continue. Peer close allows one second for a worker to drain before cleanup. Completed session entries are reaped periodically, and carrier shutdown cancels its remaining workers.

The pinned Go stream underlay opens A and B on one actual TCP carrier and sends both CONNECT requests before reading either response. The clients send data on both sessions before awaiting their echo replies. A closes, B remains usable, and C opens on the existing carrier. C's upstream closes after echo and the client observes EOF while B still transfers. Each exchange compares 128 KiB in both directions at its own loopback endpoint. Native checks cover a cancelled queue wait and a stalled connector's cleanup deadline. Client-side carrier pooling and daemon configuration remain separate.

```sh
cp "$unit_root/tests/reference_mux_trace_test.go" "$scratch/reference/pkg/protocol/mahoro_reference_mux_trace_test.go"
cp "$unit_root/tests/reference_mux_server_test.go" "$scratch/reference/pkg/protocol/mahoro_reference_mux_server_test.go"
cargo build --offline --manifest-path "$unit_root/Cargo.toml" --target-dir "$scratch/target" --example session_mux_server
export MAHORO_MIERU_MUX_PEER="$scratch/target/debug/examples/session_mux_server"
(cd reference/mihomo &&
    go test -mod=readonly -modfile "$scratch/mihomo.mod" -count=1 -timeout 25s -v \
      -run '^TestMahoroMieruTCPMuxServer$' github.com/enfein/mieru/v3/pkg/protocol) \
    > "$scratch/tcp-mux-server-oracle.log"
```

## Reciprocal TCP CONNECT client

`tcp_session::SingleSessionClient` opens one session on a connected TCP carrier. Share the client across carriers for a configured account so it retains the authenticated first-response replay window. It sends the SOCKS CONNECT target with the logical open request, validates the authenticated session status, and waits for the complete application SOCKS result. It exposes the bound address on success and preserves the SOCKS response code on refusal. The successful session forwards data and orderly closure through the same relay as the server.

The pinned Go `apis/server` regression observes the selected username and IPv4 loopback target. It returns the ordinary synthetic bind address, forwards a server-first greeting and 128 KiB in each direction, and verifies client- and server-initiated closure. A separate authenticated request gets SOCKS refusal code 5. The native in-memory check covers a domain target and a split IPv6-bound success reply with trailing application bytes. Multiplexing, UDP ASSOCIATE, alternative traffic profiles, and daemon integration remain separate.

Use the same scratch module and run:

```sh
cp "$unit_root/tests/reference_client_session_test.go" "$scratch/reference/apis/server/mahoro_reference_client_session_test.go"
cargo build --offline --manifest-path "$unit_root/Cargo.toml" --target-dir "$scratch/target" --example session_client
export MAHORO_MIERU_CLIENT_SESSION_PEER="$scratch/target/debug/examples/session_client"
(cd reference/mihomo &&
    go test -mod=readonly -modfile "$scratch/mihomo.mod" -count=1 -timeout 30s -v \
      -run '^TestMahoroMieruClientConnectSession$' github.com/enfein/mieru/v3/apis/server) \
    > "$scratch/client-session-interop.log"
```

### Standalone multiplex client

`SingleSessionClient::multiplexed` returns a cloneable CONNECT handle and a future that drives one already connected carrier. It shares first-response replay admission with the single-session client. Each CONNECT waits for the logical open and application SOCKS response, then yields its bound address and a bounded duplex stream. One writer serializes encrypted records for all sessions.

Closing a child stream sends its logical close while other streams remain usable. Dropping the last handle sends any remaining logical closes and gives the peer a bounded interval to complete them before carrier shutdown. The pinned Go server test accepts one loopback carrier. It checks the authenticated account and the distinct CONNECT targets, exchanges 128 KiB in both directions, and verifies A closes before B continues, C uses the same carrier, and C's upstream EOF leaves B alive. A Rust-only check covers a canceled CONNECT whose first carrier reply arrives late. Carrier selection, multiple-carrier pooling and daemon integration remain separate.

```sh
cp "$unit_root/tests/reference_mux_trace_test.go" "$scratch/reference/pkg/protocol/mahoro_reference_mux_trace_test.go"
cp "$unit_root/tests/reference_mux_server_test.go" "$scratch/reference/pkg/protocol/mahoro_reference_mux_server_test.go"
cp "$unit_root/tests/reference_mux_client_test.go" "$scratch/reference/pkg/protocol/mahoro_reference_mux_client_test.go"
cargo build --offline --manifest-path "$unit_root/Cargo.toml" --target-dir "$scratch/target" --example session_mux_client
export MAHORO_MIERU_MUX_CLIENT_PEER="$scratch/target/debug/examples/session_mux_client"
(cd reference/mihomo &&
    go test -mod=readonly -modfile "$scratch/mihomo.mod" -count=1 -timeout 25s -v \
      -run '^TestMahoroMieruTCPMuxClient$' github.com/enfein/mieru/v3/pkg/protocol) \
    > "$scratch/tcp-mux-client-oracle.log"
```

### UDP associations over the authenticated TCP carrier

`SingleSessionListener::serve_multiplexed_sessions` hands each CONNECT or UDP ASSOCIATE to an application handler with the authenticated username and a bounded `SessionStream`. `MultiplexClient::associate_udp` opens a UDP association on the same carrier as CONNECT streams. The server sends the normal `0.0.0.0:0` SOCKS success reply. The `tcp_session::udp` helpers preserve each datagram's address and payload in the pinned packet-over-stream envelope. The carrier still uses its TCP authentication, independent directional nonce state, and logical session sequencing.

Both directions interoperate with pinned Go clients or servers over one loopback TCP carrier. The test keeps a CONNECT open during the UDP exchange and checks that it can still transfer after the UDP association closes. The peers route A/B/A to two real local UDP sockets, check the source address on each reply, and round-trip 40 KiB across multiple encrypted records, an empty datagram, and a short datagram. A Rust-only test preserves a partially read frame across a cancelled receive and covers domain and IPv6 SOCKS addresses. Daemon integration and raw UDP carriers remain separate.

```sh
cp "$unit_root/tests/reference_mux_trace_test.go" "$scratch/reference/pkg/protocol/mahoro_reference_mux_trace_test.go"
cp "$unit_root/tests/reference_mux_server_test.go" "$scratch/reference/pkg/protocol/mahoro_reference_mux_server_test.go"
cp "$unit_root/tests/reference_mux_client_test.go" "$scratch/reference/pkg/protocol/mahoro_reference_mux_client_test.go"
cp "$unit_root/tests/reference_udp_session_test.go" "$scratch/reference/pkg/protocol/mahoro_reference_udp_session_test.go"
cargo build --offline --manifest-path "$unit_root/Cargo.toml" --target-dir "$scratch/target" --example session_udp
export MAHORO_MIERU_UDP_SESSION_PEER="$scratch/target/debug/examples/session_udp"
(cd reference/mihomo &&
    go test -mod=readonly -modfile "$scratch/mihomo.mod" -count=1 -timeout 35s -v \
      -run '^TestMahoroMieruUDPOverTCP$' github.com/enfein/mieru/v3/pkg/protocol) \
    > "$scratch/tcp-udp-oracle.log"
```

## UDP datagram metadata and payloads

`udp_header::DatagramMetadata` preserves session controls, data metadata and both ACK opcodes. `HeaderCodec` authenticates each datagram, verifies the timestamp and lengths, and returns the authenticated nonce prefix for replay admission. Each outgoing datagram gets a fresh nonce. The packet codec also supports all four low-entropy modes.

**Protocol limitation**. The pinned Mieru v3.39.0 UDP format uses one nonce for the independently encrypted header and body of a datagram. This violates ordinary AEAD nonce uniqueness. The Rust implementation keeps this behavior confined to the Mieru packet format for wire compatibility. Mieru TCP carriers use separate counters for those records.

The Go oracle emits eight metadata vectors, including both data directions and a nonzero fragment. The in-memory Go underlay and Rust exchange 17 encrypted records covering empty controls, a populated open, both ACKs, both ordinary data directions and all eight combinations of low-entropy mode and direction. The oracle compares metadata, padding, plaintext and fresh nonces.

Use the same scratch module and run:

```sh
cp "$unit_root/tests/reference_udp_header_test.go" "$scratch/reference/pkg/protocol/mahoro_reference_udp_header_test.go"
cargo build --offline --manifest-path "$unit_root/Cargo.toml" --target-dir "$scratch/target" --example udp_header_peer
export MAHORO_MIERU_UDP_HEADER_PEER="$scratch/target/debug/examples/udp_header_peer"
(cd reference/mihomo &&
    go test -mod=readonly -modfile "$scratch/mihomo.mod" -count=1 -timeout 25s -v \
      -run '^TestMahoroMieruUDPHeader$' github.com/enfein/mieru/v3/pkg/protocol) \
    > "$scratch/udp-header-oracle.log"
sed -n 's/^UDP_METADATA //p' "$scratch/udp-header-oracle.log" > "$scratch/go-udp-metadata.txt"
cmp "$unit_root/go-udp-metadata.txt" "$scratch/go-udp-metadata.txt"
```

## Low entropy data records

The Go oracle covers each of the four modes and seven mask rotations with both uniform padding values. The data ends in a partial chunk in every mode. Rust also checks inconsistent masks, mixed padding, truncated records and exact maximum lengths. The body codec leaves the authentication tag untouched.

Use the isolated module from the TCP metadata instructions above.

```sh
cp "$unit_root/tests/reference_low_entropy_test.go" "$scratch/reference/pkg/protocol/"
(cd reference/mihomo &&
    go test -mod=readonly -modfile "$scratch/mihomo.mod" -count=1 -v \
      -run '^TestMahoroMieruLowEntropy$' github.com/enfein/mieru/v3/pkg/protocol) \
    > "$scratch/entropy.log"
sed -n 's/^LOW_ENTROPY //p' "$scratch/entropy.log" > "$scratch/go-low-entropy.txt"
cmp "$unit_root/go-low-entropy.txt" "$scratch/go-low-entropy.txt"
cargo test --manifest-path "$unit_root/Cargo.toml" low_entropy
```

## Traffic pattern defaults

The traffic pattern oracle checks explicit zero values, omitted fields, signed seeds and unlock mode against Mieru's effective protobuf settings. It uses the same isolated module as the metadata checks.

```sh
cp "$unit_root/tests/reference_traffic_test.go" "$scratch/reference/pkg/protocol/"
(cd reference/mihomo &&
    go test -mod=readonly -modfile "$scratch/mihomo.mod" -count=1 -v \
      -run '^TestMahoroMieruTrafficPatterns$' github.com/enfein/mieru/v3/pkg/protocol) \
    > "$scratch/traffic.log"
sed -n 's/^TRAFFIC //p' "$scratch/traffic.log" > "$scratch/go-traffic.txt"
cmp "$unit_root/go-traffic.txt" "$scratch/go-traffic.txt"
cargo test --manifest-path "$unit_root/Cargo.toml" traffic
```

### Traffic settings on daemon TCP carriers

Both daemon roles parse the pinned base64 protobuf and apply nonce prefixes before the user hint, middle and end padding, control-record fragmentation, and the four low-entropy data modes. Clients send the SOCKS request as data when using low entropy. Each server session waits for low-entropy client data before enabling its own configured encoding. An ordinary client can therefore share the same listener.

Run the two Rust builds against the pinned Go daemon on loopback. The test validates both configuration paths and observes the nonce prefixes and the encoded length of 160 KiB in each direction. It also covers independent mode selection, a plain peer, standard and no-wait handshakes, and mandatory hints.

```sh
python3 rust/app-cases/mieru-traffic-parity.py \
  --build target/debug/mahoro --front-door target/debug/mihomo
```

### Reliable sessions over a UDP carrier

`SingleSessionClient::multiplexed_packets` and `SingleSessionListener::serve_packet_sessions` run CONNECT and UDP ASSOCIATE over a bound datagram socket. The listener authenticates the peer and account, retains the selected key for the life of a session, and shares a packet replay window across reconfiguration. Packet sessions have independent ordered receive windows, cumulative acknowledgements, retransmission timers, CUBIC windows, heartbeats and close controls.

The loopback Go peer test runs both protocol roles over each carrier. It verifies a server-first TCP stream alongside a 40 KiB datagram, an empty datagram, a change of target, and independent session closure. The Rust fault test introduces bidirectional loss, reordering and duplication in a no-wait transfer and checks the surviving stream after the UDP association closes.

Use the scratch module from the TCP metadata check.

```sh
cp "$unit_root"/tests/reference_{mux_trace,mux_server,mux_client,udp_session}_test.go "$scratch/reference/pkg/protocol/"
cargo build --offline --manifest-path "$unit_root/Cargo.toml" --target-dir "$scratch/target" --example session_udp
export MAHORO_MIERU_UDP_SESSION_PEER="$scratch/target/debug/examples/session_udp"
(cd reference/mihomo &&
    go test -mod=readonly -modfile "$scratch/mihomo.mod" -count=1 -timeout 75s -v \
      -run '^TestMahoroMieruUDPOver(TCP|Packet)$' github.com/enfein/mieru/v3/pkg/protocol)
cargo test --offline --manifest-path "$unit_root/Cargo.toml" --target-dir "$scratch/target" --test packet_sessions
```

### UDP daemon interoperability

Named listeners bind only the configured carrier transport. Outbound pools can use direct sockets or a UDP-capable dialer proxy. The packet scheduler retires a carrier for new sessions after 60 seconds and keeps existing sessions alive. Listener shutdown closes active sessions before rebinding the endpoint.

The daemon check exercises both Rust executables in both roles against pinned Go. It covers twelve simultaneous streams, port ranges, multiplexing off/default/high, a SOCKS5 hop, UDP target changes and reacquisition. A loopback relay also drops the first open, loses, duplicates and reorders data, observes profiled nonces and the 1400-byte MTU, and checks a no-wait transfer and same-port account replacement.

On account replacement, each Rust listener must send a matching close request and cause EOF at the client. The fixture verifies the control and session ID with the pinned Go packet cipher. A Go listener can close its socket before the final control reaches the relay. The test checks that the stale stream stops forwarding in this case. All listeners must remove the old connection from the controller and accept a new session with the rotated password.

```sh
python3 rust/app-cases/mieru-packet-parity.py \
  --build target/debug/mahoro --front-door target/debug/mihomo
```

The longer test holds all client and server combinations open in parallel. After 63 seconds, it checks that five fresh streams per pair use other carriers while the original stream continues to work. At 245 seconds, it checks the original stream again after two full key periods.

```sh
python3 rust/app-cases/mieru-packet-lifetime-parity.py \
  --build target/debug/mahoro --front-door target/debug/mihomo
```

### Windows executables under Wine

The same loopback tests can launch three x86-64 Windows executables on a Linux host with Wine. Set `win` to the directory containing the pinned Go reference and the two Rust binaries. The harness uses Wine's default `Z:` mapping for temporary configurations and fallback logs. The Go test driver runs on the host. Record these results separately from native Windows runs.

With MinGW, `CARGO_PROFILE_DEV_OPT_LEVEL=1` and `CARGO_PROFILE_DEV_DEBUG=0` keep the default-feature development build of EasyTier below the PE export ordinal limit.

```bash
wine_bin="$(command -v wine)"
args=(--wine "$wine_bin" --original "$win/reference.exe"
      --build "$win/mahoro.exe" --front-door "$win/mihomo.exe")
for suite in outbound traffic packet packet-lifetime; do
    python3 "rust/app-cases/mieru-$suite-parity.py" "${args[@]}" || exit 1
done
```

To check account changes, user hints, no-wait handshakes and TCP idle expiry, prepare the scratch module from the UDP carrier check and use absolute paths for `win` and `scratch`.

The inbound case keeps both TCP ports busy during two additional account changes. For a longer Windows rebind stress run, set `MAHORO_MIERU_TCP_ROTATIONS=350` and increase the Go timeout to 30 minutes. Each successful rotation establishes new authenticated streams on both ports and checks that the previous carriers have closed.

```bash
cp rust/app-cases/mieru-*_test.go "$scratch/reference/pkg/protocol/"
export MAHORO_MIERU_WINE="$wine_bin"
for flavor in go native front; do
    case "$flavor" in
        go) binary=reference ;;
        native) binary=mahoro ;;
        front) binary=mihomo ;;
    esac
    export MAHORO_MIERU_NAMED_DAEMON="$win/$binary.exe"
    export MAHORO_MIERU_NAMED_FLAVOR="$flavor"
    (cd reference/mihomo &&
        go test -mod=readonly -modfile "$scratch/mihomo.mod" -count=1 -timeout 4m -v \
          -run '^TestMahoro(NamedMieruInbound|MieruNoWait|NamedMieruTCPIdle)$' \
          github.com/enfein/mieru/v3/pkg/protocol) || exit 1
done
```

### Android emulator

Use a disposable emulator with root ADB access, a matching NDK clang wrapper, the corresponding Rust target, and three Android binaries. The host needs Linux and CPython on the same CPU architecture as the emulator for the Python test driver. The driver stages its interpreter, standard library and supporting libraries in a private temporary directory. The Go probes and Rust unit tests cross-compile for Android. Each suite runs with a private loopback interface in a new network namespace and the launcher removes its files on exit.

```sh
python3 rust/app-cases/mieru-android-parity.py \
  --serial "$ANDROID_SERIAL" --cc "$CC_x86_64_linux_android" \
  --original "$android/reference" --build "$android/mahoro" --front-door "$android/mihomo"
```

Use `--suite unit named` for standalone tests and named listener checks. Use `--suite outbound traffic packet packet-lifetime` for the daemon comparisons. All six suites run by default.
