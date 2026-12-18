# Pre-dial MITM Interception and Decoupled HTTP Engine

_Extends ADR-002 (Mihomo compatibility contract)._

Mahoro adds optional client-side MITM Interception behind a top-level `mitm:` YAML block (disabled by default) and a `mitm` Cargo feature enabled in `default` builds while excluded from `low-memory` builds. Configurations that omit `mitm:` remain 100% Mihomo-compatible, and unmatched connections remain on the existing zero-copy Passthrough path (`splice(2)`).

## Considered Options

- **HTTP `CONNECT` inbound only**: Simplest to wire, but cannot intercept TUN, SOCKS5, Redir, or TProxy traffic that carries most desktop and mobile application traffic.
- **Post-dial tunnel wrapping**: Intercepting after outbound dialing avoids refactoring `Tunnel` dialing, but wastes a full proxy/upstream handshake on local short-circuits (`reject`, Map Local) and prevents host/URL rewrites from routing to a new upstream.
- **Pre-dial tunnel interception + decoupled HTTP Engine (chosen)**: Intercepting in `Tunnel` after Sniffing and before outbound dialing covers every inbound uniformly, lets future Rewrite/Map Local rules short-circuit with zero upstream dial, and decouples TLS peeling (`MITM Interception`) from HTTP processing (`HTTP Engine`) so plaintext HTTP and decrypted HTTPS share one engine.

## Consequences

- Upstream connections dialed by the HTTP Engine must carry an internal bypass flag so they are never re-intercepted recursively by MITM.
- Decrypted streams whose initial bytes are not valid HTTP/1.x or HTTP/2 degrade cleanly to Raw TLS Fallback rather than breaking non-HTTP TLS protocols.
- Because `mitm:` is a standalone kernel-native top-level block (matching `dns:`, `tun:`, `sniffer:`), future third-party module formats (`.sgmodule`, `.plugin`, Stash overrides) will be translated by an import layer rather than dictating the core YAML schema.
