# Lazy SNI Leaf Certificates and Browser-Fingerprinted Upstream TLS

MITM Interception mints short-lived ECDSA P-256 Leaf Certificates locally on demand from the client's SNI (or destination IP) with singleflight deduplication and an in-memory LRU cache, rather than eagerly connecting upstream to clone the origin server's certificate. When dialing upstream over TLS, MITM verifies origin certificates strictly by default and defaults to browser ClientHello fingerprinting (`mitm.client-fingerprint`, falling back to `global-client-fingerprint`, then `chrome` via `shaped-rustls`, with `none` selecting standard `rustls`).

## Considered Options

- **Eager upstream certificate cloning (mitmproxy style)**: Maximizes fidelity to origin SAN/subject metadata, but adds a full upstream RTT to every client handshake and breaks pre-dial short-circuiting for ad-blocking and local mocks.
- **Standard `rustls` upstream TLS by default**: Simplest and matches non-MITM Mihomo outbounds, but exposes a non-browser JA3/JA4 fingerprint that triggers widespread Cloudflare/Akamai 403 and bot-challenge failures as soon as MITM is enabled.

## Consequences

- Leaf certificates must satisfy strict Apple/Chrome constraints out of the box (`CA:FALSE`, `serverAuth` EKU, `AKI`/`SKI`, unique serials, backdated `not_before`, validity well under 398 days), while the Root CA uses `CA:TRUE, pathlen:0` and `0600` private key permissions.
- The certificate issuer remains an async seam so per-host eager certificate cloning can be added later if an edge case ever demands origin SAN fidelity.
- Clients connecting through MITM to legacy intranet servers incompatible with Chrome ClientHello extensions can opt out with `mitm.client-fingerprint: none`.
