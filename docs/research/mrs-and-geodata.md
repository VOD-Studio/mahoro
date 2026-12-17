# `.mrs` Binary Ruleset, V2Ray Geodata (`geosite.dat`/`geoip.dat`), and MaxMind `mmdb` Specification & Interop Research

Primary-source technical reference for 100% byte-level and semantic interoperability between Mahoro (Rust) and mihomo (Go).

---

## 1. `.mrs` Binary Ruleset Wire Format (MRSv1)

### 1.1 Outer Container & Framing
- **Compression**: The entire `.mrs` file is a single standard RFC 8878 Zstandard stream (`reference/mihomo/rules/provider/mrs_converter.go:36-46`, `mrs_reader.go:17-21`) using `github.com/klauspost/compress/zstd` v1.17.9 (`reference/mihomo/go.mod:70`).
  - **Encoder defaults**: `zstd.NewWriter(w)` with no options uses `SpeedDefault` (~zstd level 3) and `WithEncoderCRC(true)` (4-byte XXH64 frame checksum) ([klauspost/compress/zstd](https://pkg.go.dev/github.com/klauspost/compress/zstd)).
  - **Decoder**: `zstd.NewReader(bytes.NewReader(buf))` accepts any valid zstd frame (including concatenated frames, any compression level, with or without checksum).
- **Empty & Export Rules**:
  - `ConvertToMrs` rejects empty rulesets (`strategy.Count() == 0` -> `"empty rule"`, `mrs_converter.go:21-23`).
  - Calling `ConvertToMrs` with `format == P.MrsRule` does **not** re-encode `.mrs`; it decodes and dumps text lines via `DumpMrs` (`mrs_converter.go:25-34`).

### 1.2 Common Decompressed Header (21 + `extra_len` bytes)
All multi-byte integers in `.mrs` (header and both payloads) are **big-endian** (`encoding/binary.BigEndian`).

| Offset | Size | Type | Value / Semantics | Source |
|---|---|---|---|---|
| `0` | 4 | `[u8; 4]` | Magic + version: `b"MRS\x01"` (`0x4D 0x52 0x53 0x01`) | `mrs_reader.go:13,24-31`, `mrs_converter.go:49` |
| `4` | 1 | `u8` | `behavior`: `0` = Domain, `1` = IPCIDR, `2` = Classical (`255` = unknown). Reader validates `_behavior[0] == strategy.Behavior().Byte()`. | `constant/provider/interface.go:121-132`, `mrs_reader.go:34-41` |
| `5` | 8 | `i64` BE | `count`: rule count (`strategy.Count()`). **Pre-dedup/pre-merge insertion count**; stored verbatim on load (`d.count = count`, `i.count = count`). | `mrs_reader.go:44-48`, `domain_strategy.go:49,62`, `ipcidr_strategy.go:50,63` |
| `13` | 8 | `i64` BE | `extra_len`: reserved extension length. Must be `>= 0` (`< 0` -> `"length is invalid"`). Writer always writes `0`. | `mrs_reader.go:51-65`, `mrs_converter.go:69-77` |
| `21` | `extra_len` | `[u8]` | Reserved bytes; reader reads and discards via `io.ReadFull`. | `mrs_reader.go:59-65` |
| `21+extra_len` | var | payload | Behavior-specific payload (`DomainSet.WriteBin` or `IpCidrSet.WriteBin`). | `mrs_reader.go:67`, `mrs_converter.go:79` |

- **Behavior `2` (`Classical`) is unsupported in `.mrs`**: `classicalStrategy` does not implement `mrsRuleStrategy` (`rules/provider/classical_strategy.go:12-64`), so both `rulesMrsParse` and `ConvertToMrs` return `ErrInvalidFormat` (`mrs_reader.go:16,69-71`, `mrs_converter.go:24,80-82`).

---

### 1.3 Behavior `0` (`Domain`): Succinct `DomainSet` Wire Layout & Semantics
Encoded by `DomainSet.WriteBin` / decoded by `ReadDomainSetBin` (`reference/mihomo/component/trie/domain_set_bin.go:9-115`), adapted from `openacid/succinct` (`component/trie/domain_set.go:4`).

#### Binary Payload Layout
| Field | Type | Constraints | Semantics | Source |
|---|---|---|---|---|
| `version` | `u8` | Must be `1` | Payload schema version | `domain_set_bin.go:11,55-62` |
| `leaves_len` | `i64` BE | Must be `>= 1` | Word count of `leaves` bitmap | `domain_set_bin.go:17,68-74` |
| `leaves` | `[u64 BE; leaves_len]` | LSB-first bit `i` in word `i>>6`, mask `1<<(i&63)` | Bit `nodeID` = `1` iff node `nodeID` is terminal | `domain_set_bin.go:21-26,75-81`, `domain_set.go:300-309` |
| `label_bitmap_len` | `i64` BE | Must be `>= 1` | Word count of `labelBitmap` | `domain_set_bin.go:29,84-90` |
| `label_bitmap` | `[u64 BE; label_bitmap_len]` | LSB-first bit packing | LOUDS-style degree bitmap: `0` = outgoing edge, `1` = end of node's edge list | `domain_set_bin.go:33-38,91-97`, `domain_set.go:131-136` |
| `labels_len` | `i64` BE | Must be `>= 1` | Byte count of `labels` | `domain_set_bin.go:41,100-106` |
| `labels` | `[u8; labels_len]` | One byte per `0`-bit in `label_bitmap` | Edge byte labels in BFS order, ascending byte-wise within each node | `domain_set_bin.go:45,107-111`, `domain_set.go:125-139` |

*(Note: `DomainMap[T]` in `component/trie/domain_map_bin.go:9-87` wraps `DomainSet.WriteBin` followed by `0x00` separator, `0x01` version, `i64 BE` value count, and serialized values; not used by `.mrs`.)*

#### Exact Key Normalization, BFS Encoding, and Lookup Rules
1. **Input validation (`ValidAndSplitDomain`, `component/trie/domain.go:32-93`)**:
   - Rejects empty string, trailing `.`, leading/trailing Unicode whitespace (`unicode.IsSpace`), any empty segment after label 0 (`a..b`, `..`), partial `*` (`*a`, `a*b`), and `+` anywhere except as sole first label of a multi-part domain (`+.example.com`).
   - `domainStrategy.Insert` additionally rejects any rule containing `/` (`rules/provider/domain_strategy.go:41-44`).
   - Lowercases via `strings.ToLower` (`domain.go:51`).
2. **Wildcard expansion (`domain_set.go:38-58`)**:
   - `+.example.com` expands into **two** internal keys: `example.com` and `+.example.com`.
   - `.example.com` (dot-wildcard, `parts[0] == ""`) rewrites `parts[0]` to `"+"`, emitting `+.example.com`.
   - `*.example.com` and `sub.*.example.com` remain as-is.
3. **CRITICAL — Rune-wise Reversal (`domain_set.go:57,90`, `common/utils/strings.go:3-9`)**:
   - Keys are reversed **by Unicode scalar value (`[]rune`)**, NOT by raw bytes (`"中文.example"` -> `"elpmaxe.文中"`, retaining valid UTF-8 per rune).
   - Sorted via `sort.Strings` (UTF-8 byte lexicographic order) and deduplicated via `slices.Compact` (`domain_set.go:102-105`, required because the BFS loop consumes at most one terminal key per node).
4. **BFS LOUDS Construction (`buildDomainSet`, `domain_set.go:107-143`)**:
   - Queue starts with `[(0, len(keys))]` at `col = 0`, `nodeID = 0`, `lIdx = 0`.
   - For each `(s, e)` in level `col`:
     - If `col == len(keys[s])`, set bit `nodeID` in `leaves` to `1` and increment `s`.
     - Partition `keys[s..e]` into maximal contiguous runs with identical byte `b = keys[frm][col]`: push child range to `next`, append `b` to `labels`, write bit `0` at `lIdx++` in `labelBitmap`.
     - Write end-of-node sentinel bit `1` at `lIdx++` in `labelBitmap`; increment `nodeID`.
   - Invariants: `nodeID` has exactly `nodeID` ones before its edge block in `labelBitmap`; for any `0`-bit at `bmIdx` belonging to `nodeID`, its label is `labels[bmIdx - nodeID]` and its child node ID is `bmIdx - nodeID + 1` (`countZeros(labelBitmap, bmIdx + 1)`, `domain_set.go:214,269`). Edge block for `nodeID > 0` starts at `select_1(nodeID - 1) + 1` (`domain_set.go:190,228`).
5. **Exact Query Semantics (`DomainSet.Has`, `domain_set.go:146-233`)**:
   - **ASCII fast path**: walks bytes back-to-front with ASCII-only lowercasing (`revLowerAt`, `domain_set.go:237-243`).
   - **Non-ASCII path**: if any byte `>= 0x80`, transforms `key = byteReverse(strings.ToLower(utils.Reverse(key)))` so `revLowerAt` observes rune-reversed lowercased UTF-8 (`domain_set.go:150-158`).
   - **Wildcard priority & backtracking**: edges are sorted by ASCII (`*` = `0x2A`, `+` = `0x2B`, `.` = `0x2E`). During node scan:
     - `'+'` (`complexWildcardByte`): immediately returns `true` (a `.` was already matched before it because `+` only appears as `+.suffix` -> `xiffus.+`, `domain_set.go:203-204`).
     - `'*'` (`wildcardByte`): pushes `wildcardCursor{bmIdx, index: i}` onto backtracking stack (does **not** immediately consume, preferring exact label matches first, `domain_set.go:205-209`).
     - Exact byte `c`: descends to child node (`domain_set.go:210-214`).
     - On hitting sentinel bit `1` (or reaching `i == len(key)-1` on a non-terminal node with non-empty stack, `domain_set.go:215-227`): pops LIFO `wildcardCursor`, skips query bytes `j = cursor.index..` up to next `'.'` or end of key; if `j == len(key)`, returns `true` iff `leaves[nextNodeId] == 1` (else continues popping stack); otherwise seeks `'.'` edge in `nextNodeId` and restarts at `i = j` (`domain_set.go:172-200`).
6. **`DumpMrs` text export compaction (`rules/provider/domain_strategy.go:77-111`)**:
   - Reverses keys (stripping trailing `'+'` to recover leading `'.'`), merges any pair `("domain", ".domain")` into `"+.domain"`, and sorts final strings lexicographically.

---

### 1.4 Behavior `1` (`IPCIDR`): `IpCidrSet` Wire Layout & Semantics
Encoded by `IpCidrSet.WriteBin` / decoded by `ReadIpCidrSet` (`reference/mihomo/component/cidr/ipcidr_set_bin.go:12-77`, `ipcidr_set.go:11-90`). *(Note: `component/trie/ipcidr_trie.go` is unused legacy code commented out in `rules/provider/ipcidr_strategy.go:19,30,39,45`.)*

#### Binary Payload Layout
| Field | Type | Constraints | Semantics | Source |
|---|---|---|---|---|
| `version` | `u8` | Must be `1` | Payload schema version | `ipcidr_set_bin.go:14,40-47` |
| `range_count` | `i64` BE | Must be `>= 1` | Number of inclusive IP ranges `rr` | `ipcidr_set_bin.go:20,53-59` |
| `ranges` | `[([u8; 16], [u8; 16]); range_count]` | `from = r.From().As16()`, `to = r.To().As16()` | Inclusive `[from, to]` bounds | `ipcidr_set_bin.go:24-33,60-74` |

#### Critical Interoperability Invariants & Traps
1. **IPv4-in-16-byte encoding**: Go's `netip.Addr.As16()` encodes IPv4 `a.b.c.d` as IPv4-mapped IPv6 `::ffff:a.b.c.d` (`00*10 || FF FF || a b c d`) ([pkg.go.dev/net/netip](https://pkg.go.dev/net/netip#Addr.As16)). `ReadIpCidrSet` decodes both endpoints via `netip.AddrFrom16(a16).Unmap()` (`ipcidr_set_bin.go:67,72`), restoring pure IPv4.
2. **CRITICAL — Mandatory `netip.Addr` Sort Order (IPv4 BEFORE IPv6)**:
   - `IpCidrSet.Merge()` normalizes via `go4.org/netipx.IPSetBuilder` into minimal, non-overlapping, non-adjacent ranges sorted by `netip.Addr.Compare` (`ipcidr_set.go:57-66`; [go4org/netipx](https://github.com/go4org/netipx)).
   - `IpCidrSet.ToIPSet()` casts directly via `unsafe.Pointer` (`ipcidr_set.go:84-86`) and `IPSet.Contains` binary-searches `rr` with `ip.Less(rr[i].from)` (`netipx/ipset.go:369-383`).
   - Because `netip.Addr.Less` orders **all IPv4 addresses strictly before all IPv6 addresses** (including `::/128`), `.mrs` writers **MUST** emit merged IPv4 ranges ascending first, followed by merged IPv6 ranges ascending. Sorting by raw 16-byte `As16()`/`u128` puts `::/16` (`0x0000...`) before `1.2.3.4` (`0x0000...ffff:0102:0304`), which silently corrupts mihomo's binary search.
3. **4-in-6 edge case**: `IsContain` strips IPv6 zones (`ip.WithZone("")`) but does **not** call `.Unmap()` on query IPs (`ipcidr_set.go:46`), so a 4-in-6 query will not match an IPv4 range unless unmapped by the caller. Conversely, serializing a `::ffff:0:0/96` range produces bytes indistinguishable from IPv4 on wire and `Unmap()`s to IPv4 on read.

---

## 2. V2Ray Protobuf Geodata (`geosite.dat` / `geoip.dat`)

### 2.1 Proto3 Wire Schema (`component/geodata/router/config.proto:1-68`)
- `GeoSiteList { repeated GeoSite entry = 1; }`
- `GeoSite { string country_code = 1; repeated Domain domain = 2; }`
- `Domain { enum Type { Plain=0, Regex=1, Domain=2, Full=3 } type = 1; string value = 2; repeated Attribute attribute = 3; }`
- `Domain.Attribute { string key = 1; oneof typed_value { bool bool_value = 2; int64 int_value = 3; } }`
- `GeoIPList { repeated GeoIP entry = 1; }`
- `GeoIP { string country_code = 1; repeated CIDR cidr = 2; bool reverse_match = 3; }`
- `CIDR { bytes ip = 1; uint32 prefix = 2; }` (`ip` must be 4 or 16 bytes; `router/condition.go:162-166`)

### 2.2 Loader Comparison: `standard` vs `memconservative` (`memc`)
Config key `geodata-loader` defaults to `"memconservative"` (`config/config.go:494`, `component/geodata/utils.go:15`); `"memc"` is aliased to `"memconservative"` (`utils.go:38-40`). *(Note: build tag `with_low_memory` in `constant/features/low_memory.go:1-5` only configures `common/pool` buffers, not geodata loading.)*

| Aspect | `standard` (`component/geodata/standard/standard.go`) | `memconservative` (`component/geodata/memconservative/`) |
|---|---|---|
| Read strategy | `io.ReadAll` full file into memory, `proto.Unmarshal` entire `GeoSiteList`/`GeoIPList` (`standard.go:16-60`). | 16 KiB `bufio.Reader` streaming wire scanner over `os.File` (`decode.go:22-104`); seeks past non-matching entries and only unmarshals the matched `GeoSite`/`GeoIP` (`cache.go:41-49,106-114`). |
| Wire assumptions | Any valid protobuf encoding/field order. | Requires outer tag `0x0A` (field 1, LEN) and **first** inner tag `0x0A` (`country_code`, field 1, LEN) (`decode.go:57,68`). |
| Fallback on non-canonical wire | N/A | Any framing error (`errInvalidGeodataFile`, varint/read errors) logs warning and falls back to `os.ReadFile` + full `proto.Unmarshal` (`cache.go:54-71,119-135`). |
| `Load*ByBytes` | Supported (used by `updater/update_geo.go:110,128,140,158` to validate downloads). | Unsupported — returns error (`memc.go:26-28,39-41`). |
| GC & Caching | No loader-side cache; relies on `utils.go` `singleflight.Group` (`StoreResult: true`, `utils.go:66-67,156`). | Calls `defer runtime.GC()` on every load (`memc.go:18,31`). Note: `GeoIPCache`/`GeoSiteCache` maps are allocated fresh per `GetGeoDataLoader()` call (`memc.go:43-45`) and discarded, so cross-rule reuse actually comes from `utils.go`'s `singleflight` caches. |

### 2.3 GeoData Semantic Traps
1. **Validation hardcodes `"CN"`**: `geodata.Verify()` loads `"CN"` for both `GeoSite.dat` and `GeoIP.dat` (`utils.go:53-64`, `init.go:103,132`); `updater/update_geo.go:128,158` validates `"cn"`. Custom `.dat` files without a `CN` entry are treated as invalid, deleted, and re-downloaded.
2. **Attribute filtering (`attr.go:9-59`, `utils.go:84-130`)**:
   - Syntax: `list@attr1@attr2` (case-insensitive via `strings.EqualFold`, AND-combined).
   - `typed_value` (`bool_value`/`int_value`) is **completely ignored**; `BooleanMatcher` only checks key presence (`attr.go:52-59`), so `bool_value=false` still matches. Negated attributes (`@!cn`) are **not** parsed specially (literally looked up as key `"!cn"`).
3. **`GeoIP.reverse_match` ignored**: Field 3 of `GeoIP` is never read (`standard.go:40`, `memc.go:23`, `condition.go:156-177`). Negation comes exclusively from rule syntax `!code` (`utils.go:74-81,149-151,163-167,189-191`).
   - Subtle bug in mihomo: `LoadGeoIPMatcher("!")` strips `'!'` without re-checking empty string (`utils.go:164-168`), unlike `LoadGeoSiteMatcher` (`utils.go:78-80`).
   - Empty host in `GEOSITE.MatchDomain("")` returns `false` before `ApplyDomain` (`rules/common/geosite.go:31-33`), so `!cn` does **not** match empty domains.
4. **Domain normalization & matcher backend divergence (`geosite-matcher`: `"succinct"` default vs `"mph"`/`"hybrid"`, `utils.go:16,44-51`)**:
   - `Metadata.RuleHost()` returns `SniffHost` if non-empty else `Host` **without** lowercasing or stripping trailing dots (`constant/metadata.go:270-276`).
   - **`succinct` (`router/condition.go:39-91`)**:
     - `Domain_Domain` inserts `"+." + d.Value` and `Domain_Full` inserts `d.Value` into `DomainSetBuilder` -> lowercased, validated by `ValidAndSplitDomain` (malformed entries fail the whole list load), and `*`/`+` are interpreted as wildcards.
     - `Domain_Plain` (`substrMatcher`) and `Domain_Regex` (`regexp.Compile`, Go RE2) run in `otherMatchers` on the **un-lowercased** `domain` (`condition.go:48-53`, `strmatcher/strmatcher.go:30-45`, `matchers.go:18-48`) — **case-sensitive**!
   - **`mph` (`router/condition.go:98-123`, `strmatcher/mph_matcher.go`, `ac_automaton_matcher.go`)**:
     - `ApplyDomain` lowercases input via `strings.ToLower(domain)` **before** matching (`condition.go:118`).
     - `Domain_Domain`/`Domain_Full` are lowercased without `ValidAndSplitDomain` (wildcards are literal bytes).
     - `Domain_Plain` uses `ACAutomaton` with a 53-char ASCII lookup table (`char2Index`, `ac_automaton_matcher.go:42-122`): unmapped ASCII bytes `< 127` silently map to index `0` (`'a'`), and bytes `>= 127` **panic** out-of-bounds.
     - `Domain_Regex` uses Go RE2 (`regexp.Compile`, case-sensitive) against already-lowercased input (uppercase literals in regex never match).
   - **Regex engine split**: `geosite.dat` uses Go stdlib RE2 (linear-time, no lookarounds/backrefs, `strmatcher.go:39`), whereas `DOMAIN-REGEX` rules use `github.com/dlclark/regexp2` with `regexp2.IgnoreCase` (`rules/common/domain_regex.go:34`).
5. **Case-insensitive asset discovery & global mutation bug (`constant/path.go:126-229`)**:
   - `MMDB()` scans `homeDir` case-insensitively for `Country.mmdb`, `geoip.db`, `geoip.metadb` (default fallback `geoip.metadb`), and **mutates global `constant.GeoipName`** (`path.go:139`). `GeoIP()` / `GeoSite()` / `ASN()` scan case-insensitively for `GeoIP.dat`, `GeoSite.dat`, `ASN.mmdb`.

---

## 3. MaxMind `mmdb` Loading & GeoIP / ASN Lookup Edge Cases

Uses `github.com/oschwald/maxminddb-golang` v1.12.0 (`go.mod:73`, mmap-backed `maxminddb.Open`, `component/mmdb/mmdb.go:58,80`).

### 3.1 GeoIP MMDB Schema Dispatch (`component/mmdb/mmdb.go:35-42,63-70`, `reader.go:12-73`)
| `Metadata.DatabaseType` | Internal Type | Decoded MMDB Record Shape | Case Handling | Source |
|---|---|---|---|---|
| `"sing-geoip"` | `typeSing` | Root UTF-8 `string` (e.g. `"cn"`) | **Not lowercased** | `reader.go:47-53` |
| `"Meta-geoip0"` | `typeMetaV0` | Root `string` **or** `[]any` of `string` (multi-code per IP, e.g. `["cn", "private"]`) | **Not lowercased** | `reader.go:55-68` |
| Any other (e.g. `GeoLite2-Country`) | `typeMaxmind` | Map `{ "country": { "iso_code": string } }` (`registered_country` ignored) | `strings.ToLower` | `reader.go:12-16,39-45` |

- **GeoIP rule matching traps (`rules/common/geoip.go:35-231`)**:
  - Rule country is lowercased on construction (`geoip.go:203`). Because `typeSing`/`typeMetaV0` do not lowercase DB values, non-lowercase DB tags fail `slices.Contains(codes, g.country)`.
  - Pseudo-country `"lan"` bypasses MMDB/GeoIP.dat (`geoip.go:48-50,104-106,213-215`): matches `IsPrivate() || IsUnspecified() || IsLoopback() || IsMulticast() || IsLinkLocalUnicast()` (`geoip.go:154-160`; excludes CGNAT `100.64.0.0/10`).
  - **Cache asymmetry**: In MMDB mode, `LookupCode` returns non-nil `[]string{}` on miss and caches it on `metadata.SrcGeoIP`/`DstGeoIP`, preventing repeated MMDB lookups (`geoip.go:77-95`). In `geodata-mode`, only matched codes are appended (`geoip.go:52-75`).
  - `dnsFallbackFilter` (`geoip.go:121-144`) inverts the match (`!match`), **except** `isLan(ip)` unconditionally returns `false` (even for `country == "lan"`).
  - Lookup errors (e.g. IPv6 query against an IPv4-only MMDB) are silently ignored (`_ = r.Lookup(...)`, `reader.go:41,49,57`).

### 3.2 ASN MMDB Schema Dispatch & Panic Trap (`component/mmdb/reader.go:27-35,75-89`, `rules/common/ipasn.go:18-73`)
| `Metadata.DatabaseType` | Decoded Fields | Return `(asn, aso)` | Edge-Case Trap |
|---|---|---|---|
| `"GeoLite2-ASN"` or `"DBIP-ASN-Lite (compat=GeoLite2-ASN)"` | `autonomous_system_number: uint32`, `autonomous_system_organization: string` | `(fmt.Sprint(num), org)` | **Zero-value miss trap**: On miss/error, returns `("0", "")` (not `("", "")`), populating `DstIPASN = "0 "` and matching `IP-ASN,0` (`reader.go:78-80`, `ipasn.go:31-38`). |
| `"ipinfo generic_asn_free.mmdb"` | `asn: string`, `name: string` (e.g. `"AS13335"`) | `(result.ASN[2:], result.Name)` | **Out-of-bounds panic in mihomo**: On miss (`result.ASN == ""`), `result.ASN[2:]` panics (`reader.go:81-84`). Mahoro must safely strip `"AS"` and return `("", "")` on empty/miss. |
| Any other (e.g. `GeoIP2-ISP`) | Unsupported | `("", "")` + warn log | `reader.go:85-88` |

- `ASN.Match` does **not** cache lookups across rules and compares `a.asn == asn` as plain decimal strings without `"AS"` prefix (`ipasn.go:31-38`).
- **Mmap reload hazard (`update_geo.go:70-75,101-106`, `mmdb.go:90-96`)**: mihomo closes the mmap `Reader` before overwriting the file in place, leaving a concurrent-lookup window.

---

## 4. Recommended Rust Crates & Implementation Mapping for Mahoro

| Component | Recommended Crate (Version) | Primary Source | Integration & Interop Notes |
|---|---|---|---|
| `.mrs` zstd | `zstd` (`0.14.5`) | [docs.rs/zstd](https://docs.rs/zstd), [crates.io/crates/zstd](https://crates.io/crates/zstd) | `zstd::stream::read::Decoder` supports multi-frame streams by default. `zstd::stream::write::Encoder` must set `.include_checksum(true)?` (matching `klauspost` default CRC) and call `.finish()?` to emit frame epilogue. |
| `.mrs` `DomainSet` | Custom (~180 LOC) | `component/trie/domain_set{,_bin}.go` | Store `leaves: Vec<u64>`, `label_bitmap: Vec<u64>`, `labels: Vec<u8>` + `Rank64`/`Select32R64` (`u64::count_ones`/`trailing_zeros`). Replicate rune-wise reversal (`s.chars().rev()`), `ValidAndSplitDomain`, and LIFO `*` backtracking verbatim. |
| `.mrs` `IpCidrSet` & `GeoIP` | Sorted merged ranges (`Vec<(u32,u32)>` + `Vec<(u128,u128)>`) | `component/cidr/ipcidr_set{,_bin}.go` | Maps 1:1 to `.mrs` wire ranges with $O(\log n)$ binary search, minimal RAM, and guarantees canonical IPv4-before-IPv6 order on `.mrs` write. |
| General IP LPM / Prefix tables | `prefix-trie` (`0.10.1`) over `ip_network_table` (`0.2.0`) | [docs.rs/prefix-trie](https://docs.rs/prefix-trie), [docs.rs/ip_network_table](https://docs.rs/ip_network_table) | Use `prefix-trie` (`JointPrefixSet`/`JointPrefixMap`, compact tree-bitmap, union/intersection/difference, `ipnet`/`cidr`) where prefix-valued LPM or set ops are needed; `ip_network_table` (`0.2.0`) is map-only without set algebra. |
| `geosite.dat` / `geoip.dat` | `prost` (`0.14.6`) | [docs.rs/prost](https://docs.rs/prost), [crates.io/crates/prost](https://crates.io/crates/prost) | `prost::Message::decode` for `standard` mode & validation; custom `BufRead + Seek` scanner using `prost::encoding::decode_varint` for `memconservative` (handle non-first `country_code` via fallback or generic tag skipping). |
| GeoSite regex vs `DOMAIN-REGEX` | `regex` (GeoSite) / `fancy-regex` (`DOMAIN-REGEX`) | `strmatcher.go:39`, `domain_regex.go:34` | `regex` matches Go stdlib RE2 linear-time semantics for `geosite.dat`; `fancy-regex` covers `regexp2` lookarounds/backreferences for `DOMAIN-REGEX`. |
| MaxMind `.mmdb` | `maxminddb` (`0.33.0`) | [docs.rs/maxminddb](https://docs.rs/maxminddb), [github.com/oschwald/maxminddb-rust](https://github.com/oschwald/maxminddb-rust) | Prefer safe `Reader::open_readfile` + `ArcSwap` for live reloads (since `open_mmap` is `unsafe` as of `0.27+` due to UB on in-place file truncation/overwrite; if mmap is required, update exclusively via write-temp + atomic `rename`). Dispatch on `reader.metadata().database_type`; use `LookupResult::decode_path(&path!["country", "iso_code"])` for `typeMaxmind` and `#[serde(untagged)] enum MetaCode { One(String), Many(Vec<String>) }` for `Meta-geoip0`. |
