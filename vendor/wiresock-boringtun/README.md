# WireSock BoringTun

A WireSock-maintained fork of [Cloudflare BoringTun](https://github.com/cloudflare/boringtun)
with AmneziaWG and WireSock protocol extensions.

BoringTun is a userspace [WireGuard®](https://www.wireguard.com/) implementation in
Rust. This fork keeps that intact and adds obfuscation: the AmneziaWG parameters, and a
protocol-imitation layer of our own.

## What this adds

**AmneziaWG extensions** — the parameters an `awg` configuration carries, on both the initiator
and the responder path:

| | |
|---|---|
| `S1`–`S4` | junk prepended to the initiation, response, cookie reply and transport packets |
| `H1`–`H4` | message-type tag values, as single values or as ranges |
| `Jc`, `Jmin`, `Jmax` | junk packets sent before the handshake |

**WireSock extensions** — beyond what AmneziaWG specifies:

- **Protocol imitation** (`--imitate-protocol dns\|quic\|sip\|stun\|auto`). The S-junk is not random
  filler but a well-formed message of the chosen protocol, so the prefix survives a parser
  rather than merely a length check. AmneziaWG implementations fill this with random bytes.
- **A probe responder.** The listen port answers an unsolicited probe with a plausible reply for
  the protocol it imitates — a DNS SERVFAIL, a QUIC Version Negotiation, a STUN Binding Success
  — so a scan sees a service rather than a silent port. Replies are only sent where they are
  truthful for that protocol.
- **A reply budget.** An aggregate ceiling on bytes sent in response to unauthenticated traffic,
  so the responder cannot be used as an amplifier.
- **Opt-in path MTU discovery (DPLPMTUD).** Disabled by default. A Linux Device peer opts in with
  per-peer UAPI keys ([docs/DPLPMTUD_DEVICE.md](docs/DPLPMTUD_DEVICE.md)); an embedder attaches an
  owning context through the additive `wireguard_pmtu_*_v1` C API
  ([docs/DPLPMTUD_FFI.md](docs/DPLPMTUD_FFI.md)). Only the measured Linux scope is qualified; the
  support table, open findings and matrix commands are in
  [docs/DPLPMTUD_QUALIFICATION.md](docs/DPLPMTUD_QUALIFICATION.md).

Classification order is load-bearing and deliberate: a datagram is matched against the
configured AmneziaWG shapes *before* it is considered as a probe. A DNS-shaped initiation from
one of our own peers is tunnel traffic, not a query to answer.

## Relationship to upstream

Derived from `cloudflare/boringtun` at
[`6dcc889`](https://github.com/cloudflare/boringtun/commit/6dcc889) (2026-06-15), which is the
current upstream `master`. The delta is 24 commits over 42 files.

Upstream's copyright notices are retained on every file that carries them, as the BSD-3-Clause
licence requires. Files added by this fork carry their own.

This fork does not aim to be upstreamed: the obfuscation layer is outside BoringTun's scope.
Upstream fixes are merged in the other direction.

## What this does not claim

- It is **not** the AmneziaWG implementation. It implements the AmneziaWG *extensions* so that
  it interoperates with one; it is not affiliated with, sponsored by, or endorsed by the
  AmneziaWG project.
- It is **not** a Cloudflare product, and is not sponsored or endorsed by Cloudflare.
- The probe responder is a plausibility measure, not a proof against a determined analyst. It
  answers a scan in the shape of the protocol it imitates; it does not claim to defeat traffic
  analysis, timing correlation, or an active prober that knows what to look for.

## Interoperability

Unit tests can only show that our client agrees with our server. Two harnesses in `scripts/`
check the claim that actually matters — that an independent AmneziaWG implementation agrees
with our wire format:

- **`awg-go-interop.sh`** — 5 checks against
  [`amneziawg-go`](https://github.com/amnezia-vpn/amneziawg-go), the reference userspace
  implementation. Needs no kernel module, so it runs anywhere.
- **`awg-interop-poc.sh`** — 8 checks against the AmneziaWG **kernel module** with `awg` from
  amneziawg-tools, covering the kernel datapath and `awg setconf`/`showconf` round-tripping.

Both include a negative control: a vanilla WireGuard server must *fail* to serve an obfuscated
client, or the positive results would prove nothing about the obfuscation.

Both are root-only, create throwaway network namespaces under run-unique names, and remove only
what they created.

## Building

```bash
cargo build --release --bin boringtun-cli --features device
```

The `device` feature — the tunnel, the UAPI and the ingress path — is **unix-only**, so a
Windows build silently excludes it. Feature flags:

| feature | |
|---|---|
| `device` | the userspace tunnel and its UAPI (unix only) |
| `ffi-bindings` | the C API in `src/ffi` |
| `jni-bindings` | the Java Native Interface bindings in `src/jni.rs` |
| `mock-instant` | replaces the clock, for tests that need to control time |

## Running

```bash
boringtun-cli [-f/--foreground] <INTERFACE-NAME>
```

Configure it with `wg`, or with `awg` from amneziawg-tools for the AmneziaWG parameters. The
UAPI socket is published in both `/var/run/wireguard/` and `/var/run/amneziawg/`, because `wg`
searches the first and `awg` the second.

UAPI requests end with a blank line, including `get=1\n\n`. Socket clients receive
one response per connection; on Linux an inherited `--uapi-fd` supports repeated and
pipelined requests in order. Partial frames are buffered without blocking the
datapath. An incomplete frame at EOF is discarded. A complete `set=1` request can
still apply earlier settings before a later setting fails; an error is not a
transaction rollback.

The transport accepts at most 32 simultaneous socket clients, 1 MiB per request
(including the terminator), and 4 MiB per response. An oversized request receives
`E2BIG` and the connection closes; an oversized response is replaced by
`EOVERFLOW`. Requests and response delivery each have an absolute five-second
deadline, checked at 100 ms intervals; trickle traffic does not extend it. Accepted
clients must also begin within that deadline. An inherited control fd may remain
idle indefinitely between transactions. A timeout closes an accepted socket
client without stopping the device; that client can reconnect.

On Linux, an inherited `--uapi-fd` is the supervisor's lifecycle channel. EOF, a broken
transport, an input or output deadline, or an oversized request (`E2BIG`) closes
that channel and stops the entire device. A supervisor must restart the device
with a fresh fd after these failures; the running device has no replacement-fd
API. A complete request with an ordinary configuration error remains nonfatal,
as does an oversized response whose `EOVERFLOW` reply is delivered within its
deadline. Supervisors must check every `errno` response and account for the
existing partial-apply behavior of complete `set=1` requests.

Logging goes to `WG_LOG_FILE` at `WG_LOG_LEVEL`. Note that a daemonised process loses its log
writer — use `--foreground` when you need output.

### Linux UDP port ownership and startup

Linux listeners and connected peer sockets share their port with `SO_REUSEPORT`,
without `SO_REUSEADDR`. Linux checks socket-owner UIDs for this sharing, preventing
a different unprivileged UID from joining the listener port with either reuse
option. Processes running under the same UID can still share it; this is not
isolation between applications under one account. See [socket(7)](https://man7.org/linux/man-pages/man7/socket.7.html).
Unsupported `SO_REUSEPORT` is a startup error, with no weaker fallback. Other
platforms retain their existing socket options.

Linux uses separate IPv4 and IPv6-only sockets so the IPv4 reuse-port group
cannot mask an exclusive IPv6 holder during a rebind. IPv4-mapped IPv6 peer
endpoints such as `[::ffff:192.0.2.1]:51820` are stored and reported as IPv4
(`192.0.2.1:51820`) and use the IPv4 send path, including timers and connected
upgrades. Native IPv6 addresses and scope IDs retain their existing meaning.

The CLI prepares its TUN queues and UAPI before dropping privileges, then creates
UDP listeners and starts workers under the final UID. `--disable-drop-privileges`
retains the caller's credentials. `--disable-multi-queue`, `--disable-connected-udp`,
and Linux `--tun-fd`/`--uapi-fd` retain their roles; an inherited TUN fd is shared
between workers and is never reopened as a queue. Queue setup failures now fail
startup instead of panicking or being ignored in a worker.

Library users can use `DeviceHandle::new_with_privilege_drop` for that ordering.
It permanently changes process-wide credentials using the existing identity
selection, including when a later startup step fails; call it before starting
other devices or application threads. `DeviceHandle::new` keeps credentials
unchanged. Its callers must keep the same socket-creating UID during later peer
upgrades and listener rebinds. Dropping UID after `new` can prevent connected
upgrades from sharing the old port, leaving peers on the shared listener, and
can prevent a rebind from reusing a port still owned by the previous UID.
Neither constructor retains extra capabilities. Startup-error path cleanup is
best-effort; a supervisor may need to remove published UAPI paths if the final
UID cannot unlink them.

### Linux fwmark and supervisor readiness

`fwmark=` applies `SO_MARK` to the listeners and existing connected peer sockets;
successful later listener rebinds and new connected sockets inherit the stored
mark. Linux requires `CAP_NET_ADMIN`, or `CAP_NET_RAW` on Linux 5.17 and newer,
to set `SO_MARK` ([socket(7)](https://man7.org/linux/man-pages/man7/socket.7.html)).
An inherited TUN and UAPI (`--tun-fd` and `--uapi-fd`) avoid the engine needing
interface-creation privileges, but do not remove this marking requirement.
This assumes unprivileged listen ports; other setup operations retain their own
permission requirements. The engine does not arrange capability retention across
its privilege drop.

The initial listeners are unmarked. A refused `fwmark=` returns a nonzero UAPI
errno and leaves the engine running. Any failed update can leave sockets with
their previous marks, or a mixture of previous and requested marks if restoring
an earlier socket also fails. This includes the first attempt: some sockets can
retain mark zero while others keep the requested mark. `get=1` reports the last
successfully stored device mark, not a fresh audit of every socket. Explicit
`fwmark=0` clears the mark and still requires permission.

If routing safety depends on the mark, the supervisor must keep egress blocked
before launching the engine, through configuration, and after any marking or
configuration failure. Send the initial `fwmark=` in a separate first `set=1`
request and require `errno=0` before configuring peers or permitting traffic.
Putting it first in a combined request only orders application of those keys:
the listeners already exist, probe replies may be enabled, and UAPI updates can
partially apply. It is not a fail-closed startup guarantee. Likewise, block egress
before a live mark change; reacting to an error cannot undo packets already sent.
On failure, keep the gate closed and stop/recreate the engine or reconcile all
socket marks before declaring readiness. The engine does not install this gate.

An optional required-mark mode is described in
[the design proposal](docs/REQUIRED_FWMARK_PROPOSAL.md). It is not implemented;
there is currently no `--require-fwmark` option.

### Server imitation auto mode

```bash
boringtun-cli --foreground --imitate-protocol auto <INTERFACE-NAME>
```

`WG_IMITATE_PROTOCOL=auto` selects the same mode. Each client can use DNS, QUIC, SIP or STUN
independently on the same server port. The first recognizable client pre-handshake datagrams
provide a temporary hint; an authenticated handshake initiation pins it to that peer before
the server frames its response. The choice survives endpoint roaming and unrelated live
configuration updates. Fixed imitation modes retain their existing behavior.

Configure matching S1–S4, H1–H4, keys and other required AmneziaWG parameters as usual: auto
detects only imitation. Pending hints are keyed by source IP **and UDP port**, expire after
30 seconds without refresh, and are capped at 1024 endpoints (oldest evicted first). They
are consumed after successful selection and never follow a peer to a new endpoint: a roam or
a configured endpoint change discards that peer's pending evidence. Removing a peer clears
every pending hint on the device, so other unresolved clients may need to resend a prelude;
learned peer modes are kept. The
outer imitation bytes are not authenticated, so a hint is camouflage metadata, not identity.
Unsolicited traffic cannot replace an already learned peer mode.

Until a protocol can be recognized, the server uses random S padding and remains unresolved.
Deliver the client's pre-handshake imitation packets to the server, especially for QUIC/STUN
or small S prefixes; a lost prelude may leave auto unresolved until a later handshake. A
recognizable complete DNS/SIP-shaped initiation can also supply the hint. Auto never sends
standalone imitation or Jc bursts. Rust/C configuration ignores domain/browser values in
auto mode; the CLI rejects `--imitate-domain` with auto. It retains
the existing header-protection policy: incompatible SIP imitation is refused with a warning,
leaving random padding; DNS/STUN retain their nonce-strength warnings when learned or
when header protection is enabled later.

A recognizable prelude can also fit an AmneziaWG packet shape by chance — for example when
the bytes a STUN request carries at S4 fall in H4 — and is then tried as that packet first.
If every such reading is refused for a reason that establishes nothing (a failed mac1; an
unknown peer, index or session; no matching handshake in flight; a failed AEAD), the datagram
still becomes evidence for its source under the rules above. The receive call reports the
same error as before, and such a datagram is never answered as a probe. Timestamp validation
follows decryption. Counter refusals, which can occur before or after AEAD, are conservatively
excluded. Local buffer failures and every other non-allowlisted error also veto fallback.
Cookie or load dispositions record nothing. Remaining
limitations: the evidence is no more authenticated than any other hint, and a refused replay
can still supply one (with header protection off, its prefix can be rewritten); colliding
probes stay unanswered; and a datagram that a peer actually accepts is never reinterpreted.

In auto mode, the probe responder may answer any supported detected protocol within the
existing aggregate reply budget. SIP probes and QUIC v1/v2 Initials remain unanswered, as
in fixed mode. `--probe-reply-rate 0` disables probe replies while keeping mode detection.

Rust embedders select `AmneziaImitationProtocol::Auto` and can read the effective per-peer
choice with `Tunn::imitation_protocol()`. C/JNI callers use imitation protocol value **5**
(`WIREGUARD_AMNEZIA_IMITATION_AUTO` in the C header). Feed the initial camouflage datagrams
to the peer's normal receive function as well as its WireGuard packets. Each `Tunn` represents
one peer; embedders must route sources to the appropriate tunnel. Replacing the local private
key, replacing the peer, or switching out of auto clears the learned choice.

## Testing

```bash
cargo test --features device
```

CI runs `rustfmt`, `cargo hack check --each-feature`, `cargo hack clippy --each-feature`,
`cargo hack test --each-feature`, the ignored integration tests, and a Windows build.

## License

[3-Clause BSD](https://opensource.org/licenses/BSD-3-Clause), as upstream. Contributions are
licensed the same way unless you state otherwise.

---

<sub>WireGuard is a registered trademark of Jason A. Donenfeld. WireSock BoringTun is not
sponsored or endorsed by Jason A. Donenfeld.</sub>

<sub>BoringTun is a project of Cloudflare, Inc. WireSock BoringTun is an independently
maintained fork and is not sponsored or endorsed by Cloudflare.</sub>

<sub>AmneziaWG is a project of AmneziaVPN. WireSock BoringTun implements its protocol
extensions for interoperability and is not sponsored or endorsed by AmneziaVPN.</sub>
