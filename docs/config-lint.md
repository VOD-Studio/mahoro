# Configuration Linter (`mahoro lint`)

`mahoro lint` is a standalone, read-only configuration linter that runs over
Mahoro's YAML and validation pipeline and emits actionable diagnostics in human
or versioned JSON form.

Per [ADR-002](architecture/DECISIONS.md#adr-002-完全兼容性契约), `mahoro lint`
is strictly separate from `mahoro -t`: it does **not** alter `mahoro -t` output,
root CLI flags, startup error order, live reload behavior, or the runtime rule
table.

## Read-Only Guarantees

Running `mahoro lint` never:

- opens TCP, UDP, Unix, named-pipe, or TUN listeners;
- creates the configuration directory or a starter `config.yaml`;
- writes cache or state files;
- downloads remote proxy providers, rule providers, modules, or geodata;
- executes `post-up`, `post-down`, or `scripts:` profile code; or
- mutates any live daemon configuration.

## Usage

```sh
mahoro lint [OPTIONS] [FILE]
```

| Option | Description |
| --- | --- |
| `-f`, `--file <PATH>` | Configuration file path, or `-` to read YAML from stdin. Defaults to `$CLASH_CONFIG_FILE` or `<home>/config.yaml`. |
| `-d`, `--dir <DIR>` | Configuration home directory used for read-only relative path checks. Defaults to `$CLASH_HOME_DIR` or standard Mihomo home. |
| `--config <BASE64>` | Base64-encoded configuration payload (or `$CLASH_CONFIG_STRING`). |
| `--age-secret-key <KEY>` | Age secret key for decrypting armored YAML (or `$CLASH_AGE_SECRET_KEY`). |
| `-m`, `--geodata-mode` | Enable `geodata-mode: true` override during analysis. |
| `--format <human\|json>` | Select output format (`human` by default). |
| `--json` | Shorthand for `--format json`. |
| `--strict` | Exit with status `1` on `warning` findings as well as `error` findings. |
| `-h`, `--help` | Print subcommand usage and exit `0`. |

Examples:

```sh
mahoro lint config.yaml
mahoro lint --json -f config.yaml
mahoro lint --strict -f - < config.yaml
```

### Compact private diagnostics (`mahoro --lint`)

Use `mahoro --lint` or `mahoro lint --compact` (with `--compact` first) for a
bounded report that does not include the input path, configuration values,
provider names or sub-rule names. Plain `mahoro lint` still produces the full
report described below. Both accept a positional file or `-f -` for stdin.

```sh
mahoro --lint -f config.yaml --json
mahoro lint --compact --json - < config.yaml
```

The compact check reads only the supplied configuration, not referenced files.
It accepts `-d`, `-f`, `-config`/`--config`, `-age-secret-key`/`--age-secret-key`
and `--json`. Supply either a file or a base64 payload, not both. Without either,
the input is `config.yaml` in the configuration home. Pass input and decryption
options explicitly; this mode does not select them from `CLASH_*` variables.
Use the full report for `--strict`, `--geodata-mode` and local data checks.

Compact JSON v1 has `version: 1`, a `diagnostics` array and a `truncated` flag.
Each diagnostic has `code`, `severity`, `path`, `message`, `line`, `column`
and, when applicable, `rule` and `previous_rule`. Indices in paths start at zero;
named maps use declaration order. Lines, columns and rule numbers start at one;
unknown coordinates are `null` and merged keys point to their definitions.
The first 1,024 findings are retained. Even omitted errors affect the exit code.
Compact codes such as `unknown-option`, `domain-shadow` and `after-match`
are separate from the full report's codes. External providers are informational.
Input errors use `input` without printing the filename or payload. Warnings
do not fail this check. Neither mode replaces `mahoro -t`.

## Exit Status

| Code | Meaning |
| --- | --- |
| `0` | Analysis completed with `0` `error` findings (and `0` `warning` findings when `--strict` is set). Informational notes (`info`), including unavailable remote/local data, **never** cause a non-zero exit status. |
| `1` | Analysis completed and reported at least one `error` finding (or at least one `warning` finding when `--strict` is set). |
| `2` | Invalid `mahoro lint` CLI invocation/flags, invalid `--config` base64, or unreadable input file. |

## Versioned JSON Output (`schema_version: 1`)

Pass `--json` or `--format json` to emit a single JSON document on stdout:

```json
{
  "schema_version": 1,
  "mahoro_version": "v1.19.35",
  "source": "config.yaml",
  "profile": {
    "target_os": "linux",
    "target_arch": "x86_64",
    "features": [
      "tun-userspace",
      "mitm",
      "mitm-script",
      "proto-faketcp",
      "proto-wireguard",
      "proto-easytier",
      "proto-masque",
      "proto-openvpn"
    ],
    "low_memory": false
  },
  "summary": {
    "errors": 0,
    "warnings": 1,
    "infos": 1,
    "total": 2
  },
  "findings": [
    {
      "code": "rule.shadowed-domain",
      "severity": "warning",
      "path": "rules[1]",
      "location": {
        "line": 12,
        "column": 5
      },
      "message": "rule #2 (`DOMAIN,api.example.com`) is shadowed by rule #1 (`DOMAIN-SUFFIX,example.com`)",
      "explanation": "Rule #1 unconditionally matches every domain matched by rule #2 before rule #2 is evaluated.",
      "related": [
        {
          "path": "rules[0]",
          "location": {
            "line": 11,
            "column": 5
          },
          "message": "earlier shadowing rule #1"
        }
      ]
    },
    {
      "code": "data.remote-provider-unverified",
      "severity": "info",
      "path": "rule-providers.remote_rules",
      "location": {
        "line": 4,
        "column": 3
      },
      "message": "remote rule-provider `remote_rules` is not fetched during offline lint",
      "explanation": "Linting never performs network requests (remote source `https://rules.example.com/<redacted>`); `RULE-SET,remote_rules` rules are treated as unresolved and will not be flagged as unconditional blockers."
    }
  ]
}
```

### Field Reference

- `schema_version` (`integer`): Currently `1`. Breaking changes to the JSON shape increment this version; additive optional fields preserve `1`.
- `mahoro_version` (`string`): Mahoro release version string.
- `source` (`string`): Input path, `<stdin>`, or `<config>`.
- `profile` (`object`): Active build profile (`target_os`, `target_arch`, compiled `features`, `low_memory`).
- `summary` (`object`): Counts of `errors`, `warnings`, `infos`, and `total`.
- `findings` (`array`): Deterministically sorted (`error` -> `warning` -> `info`, then by source line, column, path, and code). Each entry contains:
  - `code` (`string`): Stable diagnostic identifier.
  - `severity` (`"error" | "warning" | "info"`): Diagnostic severity.
  - `path` (`string`): Canonical configuration path (for example `dns.fallback-filter`, `proxies[0].type`, `rules[3]`, `sub-rules[corp][1]`).
  - `location` (`object`, optional): 1-based `line` and `column` where the setting is referenced. When a value originates from a YAML alias (`*anchor`) or merge key (`<<: *anchor`) at another line, `defined_line` and `defined_column` are also included.
  - `message` (`string`): Concise summary. Rule duplicate, shadowing, and unreachable findings always name both original 1-based rule numbers.
  - `explanation` (`string`): Actionable explanation of impact and remediation.
  - `related` (`array`, optional): Secondary pointers (such as the earlier shadowing rule or the non-UDP proxy definition).

## Diagnostic Codes

| Code | Severity | Meaning |
| --- | --- | --- |
| `config.decrypt-error` | `error` | Age-armored configuration could not be decrypted. |
| `config.yaml-syntax` | `error` | YAML syntax or UTF-8/UTF-16 decoding failure. |
| `config.yaml-schema` | `error` | YAML unmarshal type mismatch or duplicate mapping key. |
| `config.validation-error` | `error` | Semantic configuration validation error (invalid proxy, group, listener, DNS, host, rule, or MITM/script definition). |
| `config.validation-warning` | `warning` | Non-fatal validation warning (for example a skipped host entry). |
| `config.unknown-option` | `warning` | Unrecognized option key (top-level YAML anchor holders such as `p: &base` are exempted). |
| `config.misplaced-option` | `warning` | Known option placed in the wrong section or incompatible group type (for example `geoip` under `dns` instead of `dns.fallback-filter`, or `udp` on `proxy-groups` instead of `disable-udp`). |
| `config.unsupported-option` | `warning` / `error` | Removed, legacy, or unsupported option or value (such as `proxy-groups[*].type: relay` or legacy CFW keys). |
| `feature.disabled` | `error` / `warning` | Configured feature (`mitm`, `mitm-script`, `proto-wireguard`, `proto-easytier`, `proto-masque`, `proto-openvpn`, `proto-tailscale`, `proto-zerotier`, `proto-ssh`, `proto-faketcp`, `tun-userspace`, `controller-ech`) is not enabled in the current build profile. |
| `platform.unsupported` | `error` / `warning` | Configured option or rule (`UID`, `external-controller-unix`, `external-controller-pipe`, `iptables`, `tproxy`, `redir`, `routing-mark`, `tun.auto-redirect`, Linux/Android-only TUN filters) is unavailable on the target OS. |
| `dns.fallback-ineffective` | `warning` | `dns.fallback` or `dns.fallback-filter` options cannot take effect (`dns.enable: false`, empty `dns.fallback`, disabled/empty filter criteria, `geoip-code` with `geoip: false`, catch-all `nameserver-policy`, or fallback identical to `nameserver`). |
| `udp.capability-gap` | `warning` | Statically provable UDP gap: UDP rule (`NETWORK,udp`), UDP `tunnels` / tunnel listener, UDP-carrier `dialer-proxy`, UDP/QUIC DNS `#proxy`, or TUN fallback `MATCH` routing to an adapter/group statically proven not to support UDP. |
| `rule.duplicate` | `warning` | A rule repeats an earlier active rule with identical normalized matcher and flags. |
| `rule.shadowed-domain` | `warning` | An earlier active domain rule (`DOMAIN-SUFFIX`, `DOMAIN-KEYWORD`, `DOMAIN-WILDCARD`) unconditionally covers a later domain rule. |
| `rule.shadowed-cidr` | `warning` | An earlier active CIDR rule covers a later CIDR rule in the same address family with compatible `src` and `no-resolve` semantics. |
| `rule.unreachable-after-match` | `warning` | A rule appears after an earlier unconditional terminal `MATCH` rule. |
| `data.remote-provider-unverified` | `info` | Remote `http` proxy-provider or rule-provider is not fetched during offline lint. |
| `data.local-file-missing` | `info` | Local `file` proxy-provider or rule-provider path does not currently exist in the lint home directory. |
| `data.geodata-missing` | `info` | Required GeoIP, GeoSite, MMDB, or ASN database file is not present locally in the lint home directory. |
| `data.remote-module-unverified` | `info` | Remote `modules` entry (`url:`) is not fetched during offline lint. |

## Unavailable Remote and Local Data

Missing external data is distinguished from configuration defects by severity:

- Remote `http` proxy providers, remote `http` rule providers, remote `modules`,
  missing local `file` provider paths, and missing local GeoIP/GeoSite/MMDB/ASN
  databases emit `info` findings (`data.*`).
- Because `info` never triggers a non-zero exit status (even with `--strict`),
  offline CI and editor checks remain green when remote subscriptions or
  runtime-generated files are absent.
- Unresolved provider rules (`RULE-SET`) and groups backed by unresolved
  providers are treated conservatively: they are **never** flagged as
  unconditional rule blockers or false-positive UDP gaps.

## False-Positive Controls

Static analysis avoids flagging rules or options that are not unconditional
blockers at runtime:

- **Top-level YAML anchor holders** (`p: &base`) are recognized from the YAML
  event stream and not flagged as `config.unknown-option`.
- **Conditional rules** (`AND`, `OR`, `NOT`, `SUB-RULE`, `DST-PORT`, `NETWORK`,
  `GEOIP`, `GEOSITE`, `RULE-SET`, `PROCESS-*`, etc.) are never treated as
  unconditional shadowers or terminal blockers.
- **Disabled rules** and **disabled sections** (`mitm.enable: false`,
  `tun.enable: false`, `iptables.enable: false`) are not treated as active
  blockers or feature/platform errors.
- **`PASS` and `PASS-RULE`** targets (including proxy groups that can resolve to
  them) continue evaluation to subsequent rules at runtime and are never treated
  as blockers.
- **CIDR `no-resolve` asymmetry**: `IP-CIDR,...,no-resolve` is not treated as
  shadowing a later resolving `IP-CIDR` rule, because unresolved domain requests
  skip `no-resolve`.
- **UDP skip semantics**: Because Mahoro skips a matched rule for UDP packets
  when its adapter lacks UDP support, a non-UDP target is not treated as an
  unconditional blocker for later rules that can still match UDP traffic.

## Secret and Token Redaction

Diagnostics never include controller `secret` values, `authentication`
passwords, proxy credentials (`password`, `uuid`, `psk`, `token`, `private-key`,
`obfs-password`, etc.), TLS/MITM private keys or passphrases, age secret keys,
`Authorization`/`Cookie` headers, or subscription URL query strings, userinfo,
or token paths. Remote provider URLs mentioned in explanations are stripped to
`scheme://host/<redacted>`, and all emitted finding strings pass through a
defensive redaction pass before serialization.
