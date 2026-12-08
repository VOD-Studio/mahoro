# YAML Parsing, `common/structure`, `common/convert`, and `config/config.go` Schema Research

Primary sources: mihomo reference tree (`/run/media/xfy/Plextor512/Developer/mahoro/reference/mihomo/`), `go.yaml.in/yaml/v3` (`github.com/yaml/go-yaml`), and official Rust crate docs/repos (`saphyr`, `serde-saphyr`, `yaml-rust2`, `serde_yaml_ng`, `yaml-merge-keys`).

---

## 1. YAML v3 Features Mihomo Relies On

Mihomo wraps `go.yaml.in/yaml/v3 v3.0.5` (`reference/mihomo/go.mod:63`) via a thin pass-through (`reference/mihomo/common/yaml/yaml.go:5-14`) calling `yaml.Unmarshal(in, out)` and `yaml.Marshal(in)` with default options (no `KnownFields(true)`, no `yaml.NewDecoder` loop).

### Entrypoints & Pre/Post Wrappers
- **Main config (`config/config.go:608-623`)**: allocates `DefaultRawConfig()`, runs `age.DecryptBytes(buf)` (`:613`), then `yaml.Unmarshal(buf, rawCfg)` (`:618`) **in-place** over pre-populated defaults.
- **Proxy providers (`adapter/provider/provider.go:31-33, 375-394`)**: runs `age.DecryptBytes` (`:379`), calls `yaml.Unmarshal(buf, &ProxySchema{})` (`:384`). If YAML struct unmarshaling fails (e.g., raw/base64 V2Ray subscription text parses as scalar `!!str`, failing struct decode), falls back to `convert.ConvertsV2Ray(buf)` (`:385-390`). Checks `schema.Proxies == nil` (`:392`) to reject files lacking a `proxies:` key while accepting `proxies: []`. Inline/fallback providers round-trip `ProxySchema` through `yaml.Marshal` → `parser` (`:193-200`, `:261-268`).
- **Rule providers (`rules/provider/provider.go:26-33, 215-252`)**: for `YamlRule`, does **not** parse the full document at once; instead scans line-by-line, probes the header (`payload:` or `rules:`) by appending `"  - ''"` (`:224-237`), and calls `yaml.Unmarshal` on `<header>\n<single line>` per entry (`:240-252`) to bound memory.
- **Override expressions (`adapter/provider/override_expr.go:1690, 2531, 2861`)**: calls `yaml.Marshal` for YAML serialization helpers.

### `go.yaml.in/yaml/v3` Semantics Relied Upon
| Feature | `go.yaml.in/yaml/v3` Behavior | Mihomo Impact & Evidence |
|---|---|---|
| **Anchors `&` & Aliases `*`** | Full YAML 1.2 support, document-scoped (`pkg.go.dev/go.yaml.in/yaml/v3`). | Standard Clash/mihomo configs define reusable templates (`p: &p { ... }`) and reference them via `*p` / `<<: *p`. |
| **Merge Keys `<<`** | YAML 1.1 `!!merge` extension supported in `yaml.v3`: supports `<<: *a` and `<<: [*a, *b]`; explicit keys override merged keys; earlier merge items override later ones; overriding a merged key does **not** trigger duplicate-key error (`github.com/yaml/go-yaml`). | Heavily used in real-world mihomo configs for `proxy-providers`, `proxy-groups`, and `proxies`. **Caveat:** `OrderedMap.UnmarshalYAML(*yaml.Node)` (`common/orderedmap/yaml.go:47-70`) iterates `value.Content` raw without resolving `!!merge`. |
| **Unknown Struct Fields** | Silently ignored when `KnownFields(true)` is not set (`common/yaml/yaml.go:9`). | **Critical:** Top-level anchor-holder keys (e.g. `p: &p`, `pr: &pr`, `u: &u`) are ignored during `RawConfig` decode while keeping anchors alive. |
| **Duplicate Mapping Keys** | Rejected by default in `decode.go` (`mapping key "..." already defined at line ...`, `github.com/yaml/go-yaml`) for structs and `map[K]V`. | Enforced on `RawConfig` and `map[string]any`. **Exception:** `OrderedMap.UnmarshalYAML` (`common/orderedmap/yaml.go:56-68`) calls `om.Set(key, val)` per pair, so duplicates silently last-write-win in `nameserver-policy` / `proxy-server-nameserver-policy`. |
| **Multi-Document (`---`)** | `yaml.Unmarshal` decodes only the **first** document; subsequent documents are ignored (`pkg.go.dev/go.yaml.in/yaml/v3`). | Mihomo never uses `yaml.NewDecoder` loops; multi-doc files only load doc 0. |
| **Booleans (YAML 1.2 vs 1.1)** | Contextual in `yaml.v3`: `yes`/`no`/`on`/`off` coerce to `bool` when target is typed Go `bool`, but stay `string` when decoding into `any` / `map[string]any` (`pkg.go.dev/go.yaml.in/yaml/v3`). | Prevents the "Norway problem" (`NO` stays string in `proxies`/`hosts`), while typed `RawConfig` bools still tolerate YAML 1.1 spellings. |
| **Octal Integers** | Accepts both YAML 1.1 `0755` and YAML 1.2 `0o755` (`pkg.go.dev/go.yaml.in/yaml/v3`). | Rare in configs, relevant if ports/marks have leading zeros. |
| **Custom `UnmarshalYAML` / `UnmarshalText`** | `yaml.v3` invokes `yaml.Unmarshaler` and `encoding.TextUnmarshaler` (including `netip.Prefix`, `netip.Addr`). | Used by `OrderedMap` (`common/orderedmap/yaml.go:47`), `LC.Tunnel` (`listener/config/tunnel.go:21`), `TunnelMode` (`tunnel/mode.go:24`), `DNSMode`/`DNSPrefer`/`FilterMode` (`constant/dns.go:25,93,134`), `TUNStack` (`constant/tun.go:25`), `LogLevel` (`log/level.go:28`), `FindProcessMode` (`component/process/find_process_mode.go:25`), and `common/atomic` types. |

---

## 2. `common/structure` Weak-Typed Decoding & `common/convert`

### 2.1 `common/structure` Decoder Rules (`reference/mihomo/common/structure/structure.go`)

Inspired by `mitchellh/mapstructure` (`:3`), `structure.Decoder` decodes `map[string]any` into a Go struct pointer (`:38-43`).

#### Active Call Sites & `Option` Matrix
| Call Site | `TagName` | `WeaklyTypedInput` | `KeyReplacer` |
|---|---|---|---|
| `adapter/parser.go:12` (proxies) | `"proxy"` | `true` | `DefaultKeyReplacer` (`_` → `-`, `structure.go:22`) |
| `listener/parse.go:12` (listeners) | `"inbound"` | `true` | `DefaultKeyReplacer` (`_` → `-`) |
| `adapter/outboundgroup/parser.go:49`, `config/utils.go:31` | `"group"` | `true` | `nil` |
| `adapter/provider/parser.go:48`, `rules/provider/parse.go:30` | `"provider"` | `true` | `nil` |
| `adapter/outbound/shadowsocks.go:320`, `snell.go:176` | `"obfs"` | `true` | `nil` |

#### Type Coercion Matrix (`WeaklyTypedInput: true`)
| Target Go Kind | Strict Inputs | Additional Weak Inputs | Exact Go Details / Edge Cases (`structure.go`) |
|---|---|---|---|
| `int*` (`:131-156`) | `int*` | `uint*`, `float*`, `string` | `float` truncated via `int64(f)` (`:140`); `string` parsed with `strconv.ParseInt(s, 0, bits)` (`:143` — **base 0**: accepts `0x`, `0o`, `0b`, leading-`0` octal). |
| `uint*` (`:158-183`) | `uint*` | `int*`, `float*`, `string` | `int` cast via `uint64(i)` (`:165` — negative wraps!); `string` via `strconv.ParseUint(s, 0, bits)` (`:170`). |
| `float*` (`:185-210`) | `float*`, **`uint*`** | `int*`, `string` | Note: `uint*` is accepted **even without** `WeaklyTypedInput` (`:191-192`). `string` via `strconv.ParseFloat(s, bits)` (`:197`). |
| `string` (`:212-231`) | `string` | `int*`, `uint*`, `float*` | `float` formatted via `strconv.FormatFloat(f, 'E', -1, bits)` (`:223` — scientific notation!). **`bool` is NOT coerced to `string`.** |
| `bool` (`:233-250`) | `bool` | `int*` (`!= 0`), `uint*` (`!= 0`) | **`string` (e.g. `"true"`, `"1"`) and `float*` are NOT coerced to `bool`!** |
| `[]byte` (`:257-266`) | `[]uint8` / slice | `string` (even in strict mode) | Decodes `string` using `base64.StdEncoding` (`:257-265`, `structure_test.go:243-255`). |
| `encoding.TextUnmarshaler` (`:71-73, 607-627`) | `string` | Any `decodeString`-convertible scalar (`int`/`uint`/`float`) | Checked **before** primitive/struct dispatch (`:71-73`). Used by `C.DNSPrefer` (`adapter/outbound/base.go:198`), `*regexp2.Regexp` (`adapter/provider/override.go:32,37`), and `OverrideExpr` (`adapter/provider/override_expr.go:141`). |

#### Field Matching, Defaults, Nil vs Empty, and Structural Tags
- **Required by default (`:497-502, 532-534, 583-592`)**: Every exported struct field **without** `,omitempty` (and not tagged `"-"`) is mandatory; missing keys accumulate into `"'%s' has unset fields: ..."` (`:590`). Note: `TestStructure_Null` (`structure_test.go:334-350`) uses `,optional` which is **not** recognized by `structure.go`, passing only because the keys are present with `nil` values.
- **Extra map keys ignored (`:540, 566-581`)**: Unknown input keys are silently dropped unless a field has `,remain` (`:456-459`), which collects unused keys into a map.
- **Exact then case-insensitive + `KeyReplacer` lookup (`:504-527`)**:
  1. Exact lookup `dataVal.MapIndex(fieldName)` (`:504-505`).
  2. On miss, applies `KeyReplacer` (if non-nil, e.g., `_` → `-`) to both `fieldName` and every string map key, comparing with `strings.EqualFold` (`:509-526`). Because Go map iteration order is randomized, conflicting case/separator variants (e.g., both `auth_str` and `auth-str`) pick nondeterministically on fallback.
- **Defaults & `nil` preservation (`:55-59`)**: If `isNil(data)` (untyped `nil` or typed nil pointer, `:46-52`), `decode` returns `nil` **without overwriting the target field**. Callers pre-populate defaults before `Decode` (e.g., `GroupCommonOption{Lazy: true}` at `adapter/outboundgroup/parser.go:51-53`; `SocksOption{UDP: true}` at `listener/parse.go:24`; `healthCheckSchema{Lazy: true}` at `adapter/provider/parser.go:50-54`).
- **Pointers (`:68-70, 83-85`)**: A nil pointer field stays `nil` if the key is omitted or `nil`; if a non-nil value is present, `decode` allocates `reflect.New(elem)` and decodes into it (used by `overrideSchema` in `adapter/provider/override.go:10-28` to distinguish unset vs explicit `false`/`""`/`0`).
- **Nil vs Empty Slice (`:272-300`, `structure_test.go:227-241`)**: `decodeSlice` always constructs `reflect.MakeSlice(valType, 0, dataVal.Len())`, so an explicit empty YAML array `[]` yields a **non-nil** empty slice, while an omitted/null field remains `nil`. Inside a slice, `nil` elements become zero values in weak mode (`:282-286`), or error in strict mode unless element kind is `Map`/`Slice` (`:288-291`).
- **Maps (`:303-373`)**: Empty non-nil input map yields empty non-nil output map (`:335-336`); `nil` value for a map entry errors with `"filed %s invalid"` (typo in source, `:352-354`).
- **Struct Embedding & Tags (`:439-478, 493-495`)**: Anonymous embedded structs (and pointers to structs) are automatically squashed (`:445`), as are explicit `,squash` fields (`:451-454`). Tag `"-"` skips the field (`:493-495`; used for internal fields in `BasicOption` at `adapter/outbound/base.go:204-206`).

### 2.2 `common/convert` (`reference/mihomo/common/convert/`)
`ConvertsV2Ray(buf []byte) ([]map[string]any, error)` (`converter.go:16-725`) decodes proxy subscription payloads (base64 or plaintext, line-delimited URIs) into untyped `[]map[string]any` consumed by `adapter.ParseProxy` (`adapter/parser.go:11`).
- **Base64 tolerance (`base64.go:16-65`)**: `DecodeBase64` tries `RawStdEncoding`, then `StdEncoding`, else returns input verbatim (`:16-34`). `TryDecodeBase64` dispatches on `len(s)%4 == 0` (padded `Std`/`URL`) vs unpadded (`RawStd`/`RawURL`) (`:48-65`).
- **Supported URI schemes**: `hysteria`, `hysteria2`/`hy2`/`hysteria2+realm`/`hy2+realm`, `tuic`, `trojan`, `vless`, `vmess` (V2RayN base64 JSON + Xray VMessAEAD URI via `v.go:12-173`), `ss`, `ssr`, `socks`/`socks5`/`socks5h`/`http`/`https`, `anytls`, `mierus`.
- **Direct reliance on `common/structure` weak typing & `KeyReplacer`**:
  - Emits `"port"` as **`string`** for `hysteria`, `hysteria2`, `tuic`, `trojan`, `vless`, `vmess` (AEAD), `ss`, `ssr`, `socks`/`http`, `anytls` (`converter.go:50, 88, 90, 134, 175, 456, 537, 596, 639`; `v.go:25`).
  - For base64-JSON `vmess`, passes raw `json.Decoder` values (`float64` or `string`) directly into `vmess["port"]` and `vmess["alterId"]` (`converter.go:275-297`).
  - Emits `hysteria["auth_str"]` with an **underscore** (`converter.go:56`), matching `HysteriaOption.AuthString` tagged `proxy:"auth-str,omitempty"` (`adapter/outbound/hysteria.go:114`) solely via `DefaultKeyReplacer` (`adapter/parser.go:12`).
  - Deduplicates colliding proxy names as `<name>-01`, `<name>-02` (`uniqueName`, `converter.go:727-737`).
  - `v.go:175-379` (`parseXHTTPExtra`) maps Xray camelCase JSON (`downloadSettings`, `xmux`, etc.) to kebab-case `xhttp-opts`; `util.go:15-323` provides `RandHost`, `RandUserAgent`, and `VerifyMethod` (used to disambiguate `ss://` base64 encodings at `converter.go:444-448`).

---

## 3. Historical Field Quirks, Typos & Schema Traps in `config/config.go`

1. **Typo: `tls.custom-certifactes`** (`config/config.go:401`, `docs/config.yaml:61`): `RawTLS.CustomTrustCert` is tagged `yaml:"custom-certifactes" json:"custom-certifactes"` (missing `i`, transposed `c`/`t`). Must accept `custom-certifactes` for compatibility.
2. **YAML vs JSON tag divergences**:
   - `RawConfig.Rule`: `yaml:"rules" json:"rule"` (`config/config.go:456`) — plural in YAML, singular in JSON.
   - `RawGeoXUrl` vs API `GeoXUrl`: YAML input uses `geoip` / `geosite` (`:369, 372`), while REST `/configs` output `GeoXUrl` uses `geo-ip` / `geo-site` (`:95, 98`).
3. **In-place `DefaultRawConfig()` unmarshaling (`config/config.go:484-623`)**: Defaults are pre-populated on nested structs (`DNS`, `NTP`, `Tun`, `TuicServer`, `IPTables`, `Experimental`, `Profile`, `GeoXUrl`, `Sniffer`, `ExternalControllerCors`). Partial sub-blocks (e.g. `dns: { enable: true }`) **retain** all unspecified sub-field defaults (e.g., `use-hosts: true`, `fake-ip-range: 198.18.0.1/16`, 4 `default-nameserver` IPs, 2 `nameserver` URLs, `fake-ip-filter` entries).
4. **Deprecated / removed / dead fields still present in `RawConfig`**:
   - `global-client-fingerprint` (`:445, 762-764`): logs error and is ignored.
   - `experimental.fingerprints` (`:357, 834-840`): unmarshaled, never read.
   - `clash-for-android` (`:259-262, 471`): unmarshaled, never read (client metadata).
   - `tun.inet4-address` (`:285, 1688-1692, 1706`): commented out in `RawTun`; `Inet4Address` is always derived from `dns.fake-ip-range` (fallback `198.18.0.1/16`) truncated to `/30`.
   - `sniffer.sniffing` & `sniffer.port-whitelist` (`:378, 383, 1782-1833`): deprecated fallback used **only** when `sniffer.sniff` map is empty; `General.Sniffing` (`:64`) is JSON-only and never set from `RawConfig`.
   - `dns.fallback-filter.geosite` (`:256, 1605-1614`): deprecated with warning in favor of `nameserver-policy`.
   - `dns` server `dhcp://system` (`:1266-1269`): legacy alias rewritten to `system` DNS.
   - `proxy-groups` keys `routing-mark`, `interface-name`, `dialer-proxy` (`adapter/outboundgroup/parser.go:62-70`): logged as removed errors if present in the map.
5. **Polymorphic YAML shapes**:
   - `hosts` values (`config/config.go:459, 1149`) and `dns.nameserver-policy` / `dns.proxy-server-nameserver-policy` values (`:244, 246, 1345`): accept either a single `string` or `[]string` via `utils.ToStringSlice` (`common/utils/slice.go:30-45`, which stringifies arbitrary slice elements via `fmt.Sprintf("%v", ...)`).
   - `tunnels` elements (`config/config.go:437`, `listener/config/tunnel.go:21-69`): accept either compact string `"tcp/udp,127.0.0.1:6553,114.114.114.114:53[,proxy]"` or mapping `{network, address, target, proxy}`.
6. **Order-sensitive maps & comma-expanded keys**:
   - `dns.nameserver-policy` and `dns.proxy-server-nameserver-policy` (`config/config.go:244, 246, 1343-1386`) use `*orderedmap.OrderedMap[string, any]` to preserve YAML declaration order. Keys containing commas (e.g., `geosite:cn,private`, `rule-set:a,b`, `+.a.com,+.b.com`) expand into multiple ordered `dns.Policy` entries (`:1354-1376`).
7. **Case-insensitive enum / key parsing & tri-state booleans**:
   - `mode`, `log-level`, `find-process-mode`, `dns.enhanced-mode`, `dns.fake-ip-filter-mode`, `tun.stack` all lowercase via `UnmarshalText`. Note `constant/dns.go:19,47-48` defines `DNSHosts` (`"hosts"`) in `String()` but omits it from `DNSModeMapping` (`:9-13`). `DNSPrefer.UnmarshalText` (`constant/dns.go:93-100`) silently defaults unknown values to `DualStack` instead of erroring.
   - `sniffer.sniff` protocol keys are uppercased (`HTTP`/`TLS`/`QUIC`, `:1794`); `sniffer.sniff.<proto>.override-destination` is `*bool` (`:392, 1789-1792`) so `nil` inherits `sniffer.override-destination` while explicit `false` overrides `true`.
8. **Host-dependent mutation during parse (`config/config.go:717, 1680-1685`; `config/utils.go:188-206`)**: `parseIPV6` clears `rawCfg.DNS.FakeIPRange6` and `rawCfg.Tun.Inet6Address` unless `rawCfg.IPv6` is true **and** either `SKIP_SYSTEM_IPV6_CHECK=true` or the host has a global unicast IPv6 interface address.
9. **Mixed-case proxy tag**: `VmessOption.AlterID` uses camelCase `proxy:"alterId"` (`adapter/outbound/vmess.go:59`, `listener/inbound/vmess.go:35`, `docs/config.yaml:724`), unlike kebab-case peers.

---

## 4. Recommended Rust Crate Stack & Semantic Traps

### Candidate Comparison (Primary Sources)
| Crate | Backend / Spec | Merge Keys `<<` | Duplicate Keys | Maint. / Safety | Verdict |
|---|---|---|---|---|---|
| **`serde-saphyr`** ([docs.rs](https://docs.rs/serde-saphyr), [crates.io](https://crates.io/crates/serde-saphyr)) | Pure Rust `saphyr-parser` (YAML 1.2) | **Native** (`MergeKeyPolicy::Merge` default; explicit wins, earlier merge wins, cycle/budget guarded) | **Configurable** (`DuplicateKeyPolicy::Error` default; `FirstWins`/`LastWins`/`PassThrough`) | Pure safe Rust, DoS `Budget` limits, zero-copy strings | **Primary recommended deserializer** |
| **`saphyr`** + **`saphyr-parser`** ([docs.rs](https://docs.rs/saphyr), [github](https://github.com/saphyr-rs/saphyr)) | Pure Rust YAML 1.2 AST (`hashlink` ordered maps) | Not built-in; requires **`yaml-merge-keys`** (`saphyr` feature, [docs.rs](https://docs.rs/yaml-merge-keys)) or custom pass | Rejects by default (`YamlLoader::allow_duplicate_keys(false)`) | Pure safe Rust, `alias_limit` DoS guard | **Best for AST / emitter / line-by-line or `Value` manipulation** |
| **`yaml-rust2`** ([docs.rs](https://docs.rs/yaml-rust2), [github](https://github.com/Ethiraric/yaml-rust2)) | Pure Rust YAML 1.2 (drop-in fork of `yaml-rust`) | Not built-in (needs `yaml-merge-keys`) | Overwrites in `LinkedHashMap` (no built-in strict reject) | Maintained conservative API; `saphyr` is its modernized sibling | Avoid for new code; `saphyr` supersedes it |
| **`serde_yaml_ng`** ([crates.io](https://crates.io/crates/serde_yaml_ng), [github](https://github.com/acatton/serde-yaml-ng)) | **`unsafe-libyaml`** (c2rust C `libyaml`, YAML 1.1) | Not automatic (needs `yaml-merge-keys` post-pass on `Value`) | No built-in strict duplicate-key error toggle on `Mapping` | Inherits `unsafe-libyaml` (`RUSTSEC-2024-0449` unmaintained/unsafe FFI risk) | **Do not use** |

### Recommended Stack
1. **Deserialization (`RawConfig`, `ProxySchema`, `RulePayload`)**: **`serde-saphyr`** + **`serde`** + **`indexmap`** (with `serde` feature for order-preserving `nameserver-policy` maps).
   - Configure via `serde_saphyr::options!`:
     - `merge_keys: MergeKeyPolicy::Merge` (matches `yaml.v3` `<<: *a` and `<<: [*a, *b]`)
     - `duplicate_keys: DuplicateKeyPolicy::Error` (matches `yaml.v3` unique-key enforcement; note: if a config relies on duplicate keys inside `nameserver-policy`, use `DuplicateKeyPolicy::PassThrough` or handle `OrderedMap` specifically)
     - `strict_booleans: true` (YAML 1.2 booleans only; see Trap #2 below if YAML 1.1 `yes`/`no` on typed bools is desired)
     - `legacy_octal_numbers: true` (matches `yaml.v3` accepting `0755` and `0o755`)
     - Explicit `Budget` (alias/merge expansion caps to prevent billion-laughs DoS).
2. **Untyped Dynamic Value + Weak Decoder (`mahoro-structure`)**:
   - Define a small dedicated `DynValue` enum (`Null | Bool(bool) | Int(i64) | Uint(u64) | Float(f64) | String(String) | Seq(Vec<DynValue>) | Map(IndexMap<String, DynValue>)`) deserialized via `serde_saphyr` (and constructed directly by our Rust port of `common/convert`).
   - Implement a custom `StructureDecoder` (trait or derive macro) over `DynValue::Map` that faithfully mirrors `common/structure/structure.go` rules (weak coercions, required-by-default unless optional, `KeyReplacer` `_`→`-` + ASCII case-insensitive fallback, `nil` preserving defaults, `Option<Vec<T>>` distinguishing omitted `None` vs empty `Some(vec![])`, `FromStr` hook analogous to `encoding.TextUnmarshaler`, base64 `Vec<u8>`).
3. **YAML Serialization (provider/override output)**: `serde-saphyr` serializer (or `saphyr::YamlEmitter` if emitting ASTs directly).

### Semantic Traps to Guard Against
1. **Never use `#[serde(deny_unknown_fields)]` on `RawConfig` (or sub-structs)**: real mihomo configs place anchor definitions under arbitrary top-level keys (`p: &p`, `x-base: &base`); denying unknown fields breaks them.
2. **YAML 1.1 booleans & the Norway problem**: `go.yaml.in/yaml/v3` parses `yes`/`no`/`on`/`off` as `bool` **only** for typed `bool` targets, and as `string` for `any` (`map[string]any`). With `serde-saphyr`, `strict_booleans: false` (its default!) can turn unquoted `NO`/`on` into booleans in untyped contexts; set `strict_booleans: true` globally, and if legacy `yes`/`no`/`on`/`off` support on typed `bool` fields is required, use a targeted custom `Deserialize` helper on typed `bool` fields only.
3. **Partial nested structs & `DefaultRawConfig()`**: in Serde, `#[serde(default)]` on a struct field only fires when the field is missing; if a nested block like `dns:` is present with only `{ enable: true }`, **every** nested `Raw*` struct (`RawDNS`, `RawFallbackFilter`, `RawNTP`, `RawTun`, `RawTuicServer`, `RawIPTables`, `RawExperimental`, `RawProfile`, `RawGeoXUrl`, `RawSniffer`, `RawCors`) must carry `#[serde(default)]` at the struct level with `Default` matching `config/config.go:484-606`.
4. **Explicit `null` vs omitted key**: in Go `yaml.v3`, `dns: null` or `nameserver: null` zeroes the field; in `common/structure`, `isNil(data)` (`structure.go:55-59`) is a **no-op** that preserves the pre-populated default! Distinguish these two layers in Rust (serde `RawConfig` vs `StructureDecoder` for proxies/groups/providers/listeners).
5. **Nil vs empty slice (`None` vs `Some(vec![])`)**: `ProxySchema.Proxies` (`adapter/provider/provider.go:392`) and `common/structure` (`structure.go:275`) rely on omitted (`None`) != explicit `[]` (`Some(vec![])`). Model optional slices as `Option<Vec<T>>` where presence matters.
6. **Multi-document files (`---`)**: `yaml.Unmarshal` silently ignores doc 2+, whereas `serde_saphyr::from_str` errors on multiple documents; either use `from_multiple` taking `.into_iter().next()` (matching Go) or document the stricter behavior intentionally.
7. **`common/structure` coercion asymmetries**: do **not** blindly coerce `string → bool` or `bool → string` in `StructureDecoder` (mihomo's `structure.go:212-250` rejects both), do support base-0 integer string parsing (`0x`/`0o`/`0b`/`0` prefix) and `int`/`uint`→`bool` (`!= 0`), and apply `_`→`-` key normalization **only** on `proxy` and `inbound` decoders (`adapter/parser.go:12`, `listener/parse.go:12`).
8. **Ordered maps & merge keys**: `serde_saphyr` + `IndexMap` natively resolves `<<` inside `nameserver-policy` while preserving key order (strictly better than Go's `OrderedMap.UnmarshalYAML` quirk, while preserving order-sensitive matcher priority).
9. **Rule-provider streaming YAML**: `rules/provider/provider.go:215-252` tolerates huge YAML rule lists and skips malformed single lines (`if err != nil { continue }`, `:243-245`); full-document parsing can spike RAM and fail-hard on a single bad line unless replicated.
10. **Pre-YAML `age` decryption & V2Ray fallback**: decrypt `age`-armored/binary payloads before YAML parsing (`config/config.go:613`, `adapter/provider/provider.go:379`), and ensure proxy-provider YAML parse errors fall back to `ConvertsV2Ray` (`adapter/provider/provider.go:384-390`).
