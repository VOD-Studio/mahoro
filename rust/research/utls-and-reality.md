# mihomo TLS, uTLS, Reality, and ECH — Primary-Source Research & Rust Architecture

> Baseline: `metacubex/mihomo` (`Meta` @ `0455d0d2`, `reference/mihomo/go.mod:49-50`: `github.com/metacubex/tls v0.1.9`, `github.com/metacubex/utls v1.9.0-alpha.1`) and `rust/DECISIONS.md` (ADR-002, ADR-004, ADR-007).

---

## 1. mihomo TLS / uTLS / CA / ECH Semantics

### 1.1 `client-fingerprint` (uTLS)
- **Global flag removed**: Top-level `global-client-fingerprint` (`reference/mihomo/config/config.go:445`) is parsed solely to emit an error log instructing users to set per-proxy `client-fingerprint` (`reference/mihomo/config/config.go:761-764`).
- **Resolution**: `GetFingerprint(clientFingerprint)` (`reference/mihomo/component/tls/utls.go:42-60`) returns `(UClientHelloID, bool)`:
  - `""` or `"none"` → `(zero, false)` (falls back to standard `metacubex/tls`).
  - `"random"` → picks **once per process** via `once.OnceValue` using weighted choice `chrome:6, safari:3, ios:2, firefox:1` (`reference/mihomo/component/tls/utls.go:47-51,62-76`).
  - Explicit map (`reference/mihomo/component/tls/utls.go:78-101`):
    - Auto/current: `chrome` (`HelloChrome_Auto`), `firefox` (`HelloFirefox_Auto`), `safari` (`HelloSafari_Auto`), `ios` (`HelloIOS_Auto`), `android` (`HelloAndroid_11_OkHttp`), `edge` (`HelloEdge_Auto`), `360` (`Hello360_Auto`), `qq` (`HelloQQ_Auto`).
    - Classical (no `X25519MLKEM768`): `chrome120`, `firefox120`, `safari16`.
    - Deprecated: `chrome_psk`, `chrome_psk_shuffle`, `chrome_padding_psk_shuffle`, `chrome_pq`, `chrome_pq_psk`, `randomized`.
  - `"randomized"` is initialized once in `init()` with a fresh PRNG seed, `TLSVersMax_Set_VersionTLS13 = 1`, and `FirstKeyShare_Set_CurveP256 = 0` (`reference/mihomo/component/tls/utls.go:103-111`).
  - Unknown values log a warning and return `false` (`reference/mihomo/component/tls/utls.go:56-59`).
- **Handshake mutation helpers**:
  - WebSocket over uTLS calls `BuildWebsocketHandshakeState` (`reference/mihomo/component/tls/utls.go:257-280`, `reference/mihomo/transport/vmess/websocket.go:372`), which builds the preset state, forces `ALPNExtension.AlpnProtocols = ["http/1.1"]` (appending the extension if absent), and rebuilds the ClientHello.
  - `BuildRemovedX25519MLKEM768HandshakeState` (`reference/mihomo/component/tls/utls.go:282-306`) strips `X25519MLKEM768` from `SupportedCurvesExtension` and `KeyShareExtension` (used by Reality when `support-x25519mlkem768: false` and ShadowTLS).
- **Known mihomo bug in `UConfig()`**: `reference/mihomo/component/tls/utls.go:244` writes `config.EncryptedClientHelloConfigList = cfg.EncryptedClientHelloConfigList` (reversed assignment). Callers mask this by calling `ECH.ClientHandleUTLS(ctx, uConfig)` *after* `UConfig()` (`reference/mihomo/transport/vmess/tls.go:118-119`, `reference/mihomo/transport/vmess/websocket.go:366-367`, `reference/mihomo/transport/tlsmirror/client.go:78-79`). Do **not** replicate this bug in Mahoro.

### 1.2 `skip-cert-verify`, `fingerprint` (SHA-256 Pinning), and `name-cert-verify`
All standard TLS configs pass through `ca.GetTLSConfig(ca.Option)` (`reference/mihomo/component/ca/config.go:88-135`), which sets `tlsConfig.Time = ntp.Now` (`:93`) and enforces strict precedence:
1. **`fingerprint` (SHA-256 certificate pinning)** (`reference/mihomo/component/ca/config.go:101-116`, `reference/mihomo/component/ca/fingerprint.go:14-57`):
   - Rejects browser preset names (`chrome`, `firefox`, ..., `randomized`) with an explicit error pointing to `client-fingerprint` (`fingerprint.go:15-18`).
   - Strips `:` and whitespace, hex-decodes, and requires exactly 32 bytes (SHA-256 of DER `cert.Raw`) (`fingerprint.go:19-27,32`).
   - Sets `InsecureSkipVerify = true` and installs `VerifyConnection` (`config.go:106-116`).
   - Scans `state.PeerCertificates`:
     - **Leaf match (`i == 0`)**: immediately returns `nil` — **skips hostname, expiry, and chain checks** (`fingerprint.go:31-34,52`).
     - **Non-leaf match (`i > 0`)**: verifies `certs[0]` using `certs[i]` as the **sole trusted root**, `certs[1:i+1]` as intermediates, `CurrentTime = ntp.Now()`, and `DNSName = NameCertVerify` if set else `state.ServerName` (`fingerprint.go:34-51`, `config.go:110-114`).
     - No match → `errNotMatch` (`fingerprint.go:55`).
2. **`name-cert-verify` (without `fingerprint`)** (`reference/mihomo/component/ca/config.go:117-123`, `reference/mihomo/component/ca/name_cert_verify.go:10-31`):
   - Sets `InsecureSkipVerify = true` and installs `VerifyConnection` verifying `PeerCertificates[0]` against `tlsConfig.RootCAs` with explicit `DNSName = opt.NameCertVerify` and `CurrentTime = ntp.Now()`.
3. **`skip-cert-verify`** (`reference/mihomo/transport/vmess/tls.go:41`, `reference/mihomo/adapter/outbound/vless.go:84,312`):
   - Sets `InsecureSkipVerify = true`.
   - **Critical interaction**: Because Go's `tls.Config.VerifyConnection` runs *even when `InsecureSkipVerify == true`*, setting `skip-cert-verify: true` alongside `fingerprint` or `name-cert-verify` does **not** disable pinning or name verification (`reference/mihomo/component/ca/config.go:101-123`).

### 1.3 `alpn` and `servername` / `sni`
- **YAML field names differ by protocol**: VMess/VLESS use `servername` (`reference/mihomo/adapter/outbound/vless.go:89`, `vmess.go:70`); Trojan/Hysteria2/AnyTLS use `sni` (`trojan.go:52`, `hysteria2.go:53`, `anytls.go:34`).
- **`servername` / `sni` fallback precedence**:
  - TCP / H2 / gRPC / xhttp: `servername` (or `sni`) → proxy `server` (`vless.go:308-332`, `vmess.go:348-374`, `trojan.go:286-288`).
  - WebSocket (VMess/VLESS): `servername` → `ws-opts.headers.Host` → proxy `server` (`vless.go:178-183`, `vmess.go:198-203`; plus `websocket.go:360-363` fallback when `!InsecureSkipVerify`).
- **`alpn` precedence**:
  - VLESS/VMess TCP: passes `option.ALPN` (`vless.go:323`, `vmess.go:363`); H2 overrides to `["h2"]` (`vless.go:326-328`, `vmess.go:368-370`); gRPC forces `["h2"]` (`vless.go:593`, `trojan.go:377`); WebSocket forces `["http/1.1"]` (`vless.go:208`, `vmess.go:233`, and uTLS `BuildWebsocketHandshakeState`); xhttp HTTP/3 forces `["h3"]` (`vless.go:688`).
  - Trojan: defaults to `DefaultALPN = ["h2", "http/1.1"]` on TCP and `DefaultWebsocketALPN = ["http/1.1"]` on WS (`reference/mihomo/transport/trojan/trojan.go:23-24`), overridden whenever `option.ALPN != nil` — including an explicit empty slice `alpn: []` (`reference/mihomo/adapter/outbound/trojan.go:106-109,153-156`).

### 1.4 Custom CA and Client mTLS
- **Global root pool (`component/ca/config.go:18-77`)**:
  - Built lazily from `x509.SystemCertPool()` (unless `DISABLE_SYSTEM_CA=true`, `:25,51-58`) **plus** embedded `ca-certificates.crt` (unless `DISABLE_EMBED_CA=true`, `:22-24,59-61`).
  - Config reload calls `ca.ResetCertificate()` then `ca.AddCertificate(c)` for each entry in `tls.custom-certifactes` (note historical typo `certifactes`, `reference/mihomo/config/config.go:401`, `reference/mihomo/hub/executor/executor.go:91-96`). `AddCertificate` accepts PEM **or** raw DER (`component/ca/config.go:39-44`).
  - `Option.ZeroTrust` (used by core self-updater, `component/updater/update_core.go:179,202`) ignores system/custom CAs and trusts only embedded `ca-certificates.crt` (`component/ca/config.go:95-96,137-145`).
- **Client mTLS & inbound certs (`component/ca/keypair.go:27-103`)**:
  - `certificate` + `private-key` accept inline PEM first, then safe file path (`C.Path.IsSafePath`), with `fswatch` hot reload (`keypair.go:35-75`).
  - `LoadCertificates` (`keypair.go:78-103`) loads PEM inline or from safe path for `client-auth-cert`.

### 1.5 ECH (Encrypted Client Hello)
- **Outbound options (`reference/mihomo/adapter/outbound/ech.go:12-41`)**: `ech-opts: { enable, config, query-server-name }`:
  - If `config != ""`: standard Base64 (`base64.StdEncoding`) decoded into raw RFC/draft-18 `ECHConfigList` bytes (`ech.go:24-31`).
  - Otherwise: resolves DNS **HTTPS RR (Type 65)** via `ProxyServerHostResolver` (`ech.go:33-38`, `component/resolver/resolver.go:222-227`, `dns/resolver.go:129-149`), extracting the first `SVCBECHConfig` parameter; `query-server-name` overrides the DNS query domain without changing TLS `ServerName`.
- **TLS wiring (`reference/mihomo/component/ech/ech.go:15-51`)**: Both `ClientHandle` (std TLS) and `ClientHandleUTLS` (uTLS) assign `EncryptedClientHelloConfigList` and clamp non-zero `MinVersion`/`MaxVersion < TLS 1.3` up to `VersionTLS13`.
- **Server-side / key generation (`reference/mihomo/component/ech/key.go:21-171`, `echparser/echparser.go:12-147`)**:
  - Supports ECH version `0xfe0d` (draft-ietf-tls-esni-18), `DHKEM_X25519_HKDF_SHA256` (`0x0020`), `KDF_HKDF_SHA256` (`0x0001`), AEADs `AES-128-GCM` (`0x0001`), `AES-256-GCM` (`0x0002`), `ChaCha20Poly1305` (`0x0003`).
  - PEM block type `"ECH KEYS"` encoding repeated `(uint16-prefixed privkey || uint16-prefixed ECHConfig)` pairs (`key.go:77-108`), with `fswatch` hot reload (`key.go:110-159`).

---

## 2. Exact Reality Authentication Handshake

### 2.1 Configuration & Constraints
- **Outbound YAML (`reference/mihomo/adapter/outbound/reality.go:13-47`)**:
  - `public-key`: Base64 **RawURL** (unpadded URL-safe) 32-byte X25519 public key (`reality.go:25-33`).
  - `short-id`: hex string up to 16 chars (8 bytes), decoded into zero-initialized `[8]byte` — **right-padded with `0x00`** (`reality.go:35-42`, `component/tls/reality.go:29`).
  - `support-x25519mlkem768` (default `false`): when `false`, strips `X25519MLKEM768` from SupportedGroups and KeyShare for compatibility with older Reality servers (`component/tls/reality.go:58-63`).
- **Preconditions**: Requires `tls: true`, mutually exclusive with ShadowTLS/Restls/JLS (`adapter/outbound/vless.go:536-558`, `trojan.go:329-344`), requires a non-empty `client-fingerprint` (`transport/vmess/tls.go:114-117,130-132`), and is disallowed on xhttp HTTP/3 (`vless.go:696-698`).

### 2.2 Client-Side Wire Handshake (`reference/mihomo/component/tls/reality.go:38-132`)
1. **Build uTLS ClientHello**: Create `utls.UClient` with `Time: ntp.Now`, `ServerName`, `InsecureSkipVerify: true`, `SessionTicketsDisabled: true`, and custom `VerifyConnection` (`reality.go:43-56`). If `!SupportX25519MLKEM768`, run `BuildRemovedX25519MLKEM768HandshakeState` (`:58-63`).
2. **Zero SessionID in raw ClientHello**: In `hello.Raw` (TLS Handshake message without the 5-byte record header: `1B type | 3B len | 2B legacy_version | 32B random | 1B session_id_len | 32B session_id | ...`), zero `hello.Raw[39 : 71]` so the AAD has an all-zero SessionID (`reality.go:65-69`).
3. **Construct 16-byte SessionID plaintext** (`reality.go:71-77`, verified against server parse at `metacubex/utls@v1.9.0-alpha.1/reality.go:423-425`):
   ```
   Offset  Len  Field
   0..3    3    ClientVer = {1, 8, 2}          (overwrites bytes 0..2 after PutUint64)
   3..4    1    0x00                           (high byte of 64-bit Unix time; unused by server)
   4..8    4    Big-endian uint32(ntp.Now().Unix())
   8..16   8    ShortID[0..8]                  (hex-decoded, right-padded with 0x00)
   ```
4. **Derive `authKey` via X25519 + HKDF-SHA256** (`reality.go:80-110`):
   - Extract ephemeral client X25519 private key from `HandshakeState.State13.KeyShareKeys.Ecdhe` (fallback `MlkemEcdhe` when hybrid keyshare is used; retry up to 3 times if nil, `:80-98`).
   - Compute `shared = X25519(ecdhe_priv, realityConfig.PublicKey)` (32 bytes, `:99-105`).
   - Derive 32-byte `authKey = HKDF-SHA256(ikm = shared, salt = hello.Random[0..20], info = b"REALITY")` (`:106-110`; Go overwrites `authKey` in place, which aliases `verifier.authKey`).
5. **Encrypt SessionID with AES-256-GCM** (`reality.go:111-114`):
   - Key: `authKey` (32 bytes → **AES-256-GCM**).
   - Nonce: `hello.Random[20..32]` (12 bytes).
   - Plaintext: `hello.SessionId[0..16]` (16 bytes).
   - AAD: `hello.Raw` (entire ClientHello handshake message with `Raw[39..71]` zeroed).
   - Output: 16B ciphertext + 16B GCM tag = 32 bytes → written into `hello.SessionId[0..32]` and copied into `hello.Raw[39..71]`.
6. **Execute TLS 1.3 handshake** (`reality.go:118-121`) with the modified `hello.Raw` included in the TLS 1.3 handshake transcript.
7. **Server Proof Verification (`realityVerifier.VerifyConnection`, `reality.go:174-197`)**:
   - Inspect `PeerCertificates[0]`: if `PublicKey` is `ed25519.PublicKey` and `HMAC-SHA512(key = authKey, msg = ed25519_pub)` equals `certs[0].Signature` (64 bytes), set `verified = true` and return `nil` (`:177-184`).
   - Otherwise, verify `PeerCertificates` as a standard X.509 chain for `DNSName = serverName` at `ntp.Now()` (`:185-196`).
8. **Active-Probe / MITM Fallback (`reality.go:125-128,134-165`)**:
   - If TLS succeeded via real X.509 cert (`verified == false`), spawn `realityClientFallback` (sends an HTTP/2 `GET https://<serverName>` with `User-Agent: fingerprint.Client` and `Cookie: padding=<30..61 '0's>`, sleeps 5–14 s, closes) and return `"REALITY authentication failed"`.

### 2.3 Server-Side Counterpart (`reference/mihomo/listener/reality/reality.go:25-123` & `metacubex/utls@v1.9.0-alpha.1/reality.go:200-587`)
- Concurrently dials real `dest` and mirrors client bytes to `dest` via `realityMirrorConn` while reading ClientHello (`utls/reality.go:351-387`).
- Validates `vers == TLS 1.3` and `ServerNames[sni]` (`:385`), extracts client X25519 pubkey from `X25519` (32B) or trailing 32 bytes `[1184:]` of `X25519MLKEM768` (1216B) (`:389-402`).
- Recomputes `authKey`, zeroes `clientHello.sessionId` inside `clientHello.original`, decrypts with AES-256-GCM, restores ciphertext into `sessionId`, and checks `ClientVer`, `|now - ClientTime| <= MaxTimeDiff`, and `ShortIds[ClientShortId]` (`:404-436`).
- On success: mimics `dest`'s TLS 1.3 handshake record sizes (`realityTypes`, `:479-530`), sends a cached self-signed Ed25519 cert with its last 64 bytes overwritten by `HMAC-SHA512(authKey, ed25519_pub)` (`:200-205,272-284`). Note `listener/reality/reality.go:57` converts `MaxTimeDifference` as `time.Duration(c.MaxTimeDifference) * time.Microsecond` (watch unit compatibility!) and `:96-98,113-115` forces `CloseWrite() -> Close()` to avoid Reality server half-close memory leaks.
- On failure: transparently proxies raw TCP bidirectionally to `dest` with optional `LimitFallbackUpload`/`LimitFallbackDownload` token-bucket rate limiting (`utls/reality.go:137-170,445-450,563-573`).

---

## 3. Concrete Rust Dual-Backend Architecture (ADR-007) & Traps

### 3.1 Proposed Crate & Feature Layout (`mahoro-tls`)
Per `rust/DECISIONS.md` (ADR-004, ADR-007), isolate all TLS behind a unified async stream trait (`TlsStream: AsyncRead + AsyncWrite + Unpin + Send`, plus `connection_state()` exposing ALPN, TLS version, peer certs, and raw underlying buffer access for VLESS Vision):

```toml
# Cargo.toml feature matrix
[features]
default = ["tls-rustls-aws-lc"]          # Batch 1 desktop/server default
tls-rustls-aws-lc = ["rustls/aws_lc_rs"] # Full TLS 1.3, ECH (HPKE), X25519MLKEM768
tls-rustls-ring   = ["rustls/ring"]      # Fallback when aws-lc-sys unavailable (no ECH/PQ)
tls-rustls-pure   = ["rustls-rustcrypto"]# Zero-C targets (mips/loongarch64/embedded)
utls-boring       = ["boring2", "tokio-boring2"] # Browser ClientHello spoofing (ADR-007)
reality           = ["x25519-dalek", "hkdf", "aes-gcm", "hmac", "sha2", "ed25519-dalek"]
```

| Capability | Default (`rustls` 0.23 + `aws-lc-rs`) | `utls-boring` (`boring2` / patched BoringSSL) | Reality Engine |
|---|---|---|---|
| Standard TLS 1.2 / 1.3, ALPN, SNI, mTLS | Native (`docs.rs/rustls/0.23`) | Native (`docs.rs/boring2`) | TLS 1.3 only |
| `skip-cert-verify`, `fingerprint`, `name-cert-verify` | Custom `ServerCertVerifier` wrapping `WebPkiServerVerifier` (`docs.rs/rustls/latest/rustls/client/danger/trait.ServerCertVerifier.html`) | `SSL_CTX_set_custom_verify` + `webpki` / BoringSSL X509 store | Custom verifier checking `HMAC-SHA512` over Ed25519 leaf pubkey + fallback X.509 check |
| Custom CA (`tls.custom-certifactes`) + embedded + system | `RootCertStore` (`rustls-native-certs` + `webpki-roots` + PEM/DER loader) | `X509StoreBuilder` populated from same unified CA store | Uses system/custom roots only on fallback verification |
| ECH Client (`ech-opts`) | Native `ClientConfig::builder().with_ech(EchMode::Enable(..))` (`docs.rs/rustls/latest/rustls/struct.ConfigBuilder.html#method.with_ech`) — **requires `aws-lc-rs` HPKE** (`ring` lacks HPKE) | `ConnectConfiguration::set_ech_config_list` (`docs.rs/boring2`) | Not combined with Reality |
| ECH Server (`tls.ech-key`) | **Unsupported in `rustls` 0.23** (client-only per `github.com/rustls/rustls` 0.23 track) | Supported via BoringSSL `SSL_ECH_KEYS` (`SSL_CTX_set1_ech_keys`) | N/A |
| Browser `client-fingerprint` (JA3/JA4/GREASE/ALPS/CertCompression) | **Not supported** (upstream `rustls` explicitly declines ClientHello parroting) | Native via `boring2` (`set_grease_enabled`, `set_permute_extensions`, `set_extension_permutation`, ALPS, Brotli/Zstd cert compression, `X25519MLKEM768` groups; `github.com/0x676e67/boring2`) | Needs browser ClientHello + raw `SessionID` patching |
| Reality ClientHello `SessionID` patching | **Not possible** with stock `rustls` | **Not possible** with stock `boring` without C patch (`SSL_set_client_hello_fixup_cb` + `SSL_set1_client_x25519_private_key`) | **Dedicated TLS 1.3 Reality handshake module** (or patched `boring2` / custom `rustls`-style ClientHello framer) |

### 3.2 Critical Architectural Decision: Reality Implementation
Stock `rustls` and stock `boring` both forbid overwriting `legacy_session_id` *after* marshaling ClientHello while keeping the modified bytes in the TLS 1.3 transcript hash and reading out the ephemeral X25519 private key. Two viable paths exist for Mahoro:
1. **Recommended (Pure-Rust Reality TLS 1.3 Engine + BoringSSL ClientHello templates or uTLS framer)**:
   - Reality is strictly **TLS 1.3**, **single-flight X25519 / X25519MLKEM768**, **no session resumption**, and **fixed 1-cert Ed25519 auth** (plus standard X.509 fallback).
   - Building a dedicated pure-Rust `mahoro-reality` TLS 1.3 client+server engine (reusing `aws-lc-rs` or RustCrypto primitives + exact wire-template ClientHello profiles for `chrome`/`firefox`/`safari`/`ios`/`edge`/`random`) works **even when `utls-boring` is disabled on embedded targets** (zero C dependency!), gives byte-exact control over `hello.Raw[39:71]` and transcript hashing, and naturally supports server-side `listener/reality` (which BoringSSL cannot easily mirror record-by-record).
2. **Alternative (Patched `boring-sys2` fork)**:
   - Carry a small BoringSSL C patch adding `SSL_set_client_hello_fixup_cb` and ephemeral X25519 key export, enabling full Chrome/BoringSSL ClientHello fidelity for Reality client when `utls-boring` is enabled — at the cost of maintaining a C fork and losing Reality on `no-utls-boring` embedded builds.

### 3.3 Cross-Compilation & Linking Traps
1. **`aws-lc-sys` vs `boring-sys` / `boring-sys2` duplicate C symbols (CRITICAL)**:
   - Both AWS-LC and BoringSSL are BoringSSL forks exporting identical C symbols (`EVP_*`, `AES_*`, `SHA256_*`, `SSL_*`). Linking both into one binary causes fatal linker collisions unless symbol prefixing is active (`github.com/aws/aws-lc-rs`).
   - **Mitigation**: Keep `aws-lc-sys` default symbol prefixing enabled (**never** set `AWS_LC_SYS_NO_PREFIX=1`), verify `boring-sys2` prefixing or build with `tls-rustls-ring` + `utls-boring` if symbol collisions arise on any target, and add a CI link test for `--features tls-rustls-aws-lc,utls-boring`.
2. **BoringSSL (`boring-sys` / `boring-sys2`) build & cross-compile friction**:
   - Requires `cmake`, `perl`, C/C++ cross-compiler (`CC`/`CXX`), and `libclang` (`bindgen`) on the build host; targeting `musl` from a `glibc` host causes `bindgen` header/struct-layout mismatches unless `BINDGEN_EXTRA_CLANG_ARGS="--sysroot=..."` or `cross` containers are configured (`github.com/cloudflare/boring`).
   - Cold embedded targets (`mips`, `mipsel`, `loongarch64`, `riscv64` musl static) must disable `utls-boring` (per ADR-004/ADR-007) and gracefully downgrade `client-fingerprint` with a warning (or route Reality through pure-Rust `mahoro-reality`).
3. **`aws-lc-sys` platform caveats**:
   - Non-FIPS builds use pre-generated bindings and need only a C compiler (no CMake/Go/bindgen), and `riscv64` is CI-tested (`github.com/aws/aws-lc-rs`).
   - On Windows x86/x86_64, `nasm` is required unless `prebuilt-nasm` feature or `AWS_LC_SYS_PREBUILT_NASM=1` is set (`docs.rs/aws-lc-sys`).
   - If a target (`mips`/`loongarch64` musl) fails C compilation in `aws-lc-sys`, fall back via Cargo feature to `tls-rustls-ring` or pure-Rust `CryptoProvider` (note: disabling `aws-lc-rs` disables `rustls` ECH unless a RustCrypto HPKE `Hpke` impl is plugged into `rustls::crypto::CryptoProvider`).

### 3.4 Semantic Parity Traps (Go mihomo vs Rust)
1. **IP literal in `servername` / `sni`**:
   - Per RFC 6066 §3, `rustls-pki-types::ServerName::try_from("1.2.3.4")` produces `ServerName::IpAddress` and **omits** the SNI extension while matching `iPAddress` SANs (`docs.rs/rustls-pki-types`, `github.com/rustls/rustls/issues/1310`). Server-side `rustls` rejects incoming ClientHellos that illegitimately put IP literals in SNI. Ensure config parsing routes raw IP strings to `ServerName::IpAddress` rather than failing DNS validation.
2. **Empty `servername` + `skip-cert-verify: true`**:
   - `rustls::ClientConnection::new` requires a `ServerName` argument even when verification is skipped; use `ServerName::IpAddress(0.0.0.0)` (which omits SNI) when `ServerName == ""` and `skip-cert-verify: true` (matching Go omitting SNI when `ServerName == ""`).
3. **`skip-cert-verify: true` combined with `fingerprint` or `name-cert-verify`**:
   - Do **not** short-circuit to a no-op `ServerCertVerifier` when `skip-cert-verify: true` if `fingerprint` or `name-cert-verify` is set; replicate `ca.GetTLSConfig` precedence (`fingerprint` > `name-cert-verify` > `skip-cert-verify` > standard WebPKI).
4. **Leaf vs non-leaf `fingerprint` pinning**:
   - Leaf match (`i == 0`) must **bypass** expiry and hostname validation (`component/ca/fingerprint.go:31-34,52`), whereas intermediate/root match (`i > 0`) must verify leaf→pinned chain with `DNSName` (`name-cert-verify` else `servername`) and NTP time (`fingerprint.go:34-51`).
5. **NTP clock injection**:
   - mihomo passes `ntp.Now` into `tls.Config.Time` (`component/ca/config.go:93`), `Reality` timestamp (`component/tls/reality.go:71`), and X.509 verification (`reality.go:188`). In `rustls`, supply a custom `TimeProvider` on `ClientConfig` (via `with_custom_time_provider`) and pass NTP time into custom `ServerCertVerifier::verify_server_cert` / BoringSSL `X509_VERIFY_PARAM_set_time`.
6. **ECH rejection & `ClientConfig` caching**:
   - In `rustls` 0.23, `EchMode::Enable` binds a single `EchConfig` to `ClientConfig` (`docs.rs/rustls/latest/rustls/client/struct.ClientConfig.html`); dynamically resolved DNS HTTPS ECH configs must either build per-dial `ClientConfig` or cache keyed by `(proxy_id, ech_config_bytes)`. On ECH rejection, `rustls` verifies the outer cert against `public_name` and surfaces retry configs.
7. **VLESS `xtls-rprx-vision` interaction**:
   - mihomo's Vision uses `unsafe` reflection into `tls.Conn` / `utls.UConn` (`input` / `rawInput` fields) to splice raw TCP bytes bypassing outer TLS 1.3 (`reference/mihomo/transport/vless/vision/vision.go:42-113`). Rust's `rustls` and `boring` do **not** expose internal decrypted/raw record buffers via reflection; Mahoro's `TlsStream` abstraction must explicitly support an `into_parts()` / raw-bypass state machine (draining buffered plaintext + raw unread bytes from the wrapper before switching to direct TCP copy) across **both** `rustls`, `boring2`, and `mahoro-reality` backends.
8. **`alpn` under WebSocket + uTLS**:
   - Remember mihomo's `BuildWebsocketHandshakeState` overrides uTLS preset ALPN (`["h2", "http/1.1"]`) to `["http/1.1"]` (`component/tls/utls.go:257-280`); in `boring2`, explicitly call `set_alpn_protos(b"\x08http/1.1")` for WS outbounds *after* applying the browser profile, or servers will negotiate HTTP/2 and break RFC 6455 Upgrade.
