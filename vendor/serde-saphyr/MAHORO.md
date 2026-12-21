# serde-saphyr 3.1.0

This copy uses the crates.io package for serde-saphyr 3.1.0, upstream commit
`2df68bfc02d60207286174871e76180fcde31a03`. The registry package checksum is
`5587fbafefea75483aab6909a20bb990d235b20b98e9d021e41c761cc9b38d02`.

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
