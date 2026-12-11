# serde-saphyr 3.0.0

This copy uses the crates.io package for serde-saphyr 3.0.0, upstream commit
`9c7d4cb6aab1b57aa976986a851f9de71930a612`. The registry package checksum is
`cc57e92db721674b093ae5f4381b58270e51703cb03c967c9b9cbb3a3195fe58`.

The patch adds two opt-in Serde newtype markers. `__yaml_literal_map` visits
every entry in one mapping and reads merge keys literally. `__yaml_skip_ignored_nodes`
consumes ignored nodes without applying mapping rules to them and makes any
declared anchors available to the consuming fields. Ordinary maps keep the
original duplicate checking and merge semantics.

Mahoro uses the literal mapping mode for `dns.nameserver-policy` and
`dns.proxy-server-nameserver-policy`. Both retain the first position of a
repeated key and use its last value. The configuration reader opts into
skipping unconsumed nodes so that aliases to policy maps can be declared under
unknown fields.
