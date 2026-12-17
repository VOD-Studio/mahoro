# Mahoro Domain Glossary

> Maps mihomo (Go) domain concepts, types, and modules to consistent Mahoro (Rust) names across all workspace crates. Expand as new units are ported.

| mihomo (Go) Term / Path | Meaning | Mahoro (Rust) Name / Crate |
| --- | --- | --- |
| `constant.Metadata` (`constant/metadata.go`) | Per-connection routing metadata (src/dst IP, port, host, network, inbound, process, UID, DSCP, DNS mode) | `mahoro_common::Metadata` |
| `constant.Proxy` / `constant.ProxyAdapter` | Unified outbound interface (`DialContext`, `ListenPacketContext`, `SupportUDP`, `Addr`, `Type`) | `mahoro_outbound::ProxyAdapter` trait |
| `constant.Conn` / `constant.PacketConn` | Proxied TCP stream / UDP packet connection | `mahoro_net::ProxyStream` / `mahoro_net::PacketConn` |
| `constant.Rule` (`rules/`) | Routing rule matching `Metadata` against criteria (`Match`, `Adapter`, `Payload`, `ShouldResolveIP`) | `mahoro_rules::Rule` trait |
| `constant.RuleSet` / `mrs` (`rules/provider/`) | Compiled binary (`mrs`, zstd-compressed) or text/yaml rule provider | `mahoro_rules::RuleSet` / `mahoro_rules::mrs` |
| `component/trie` (`DomainTrie`) | High-speed domain suffix/wildcard trie | `mahoro_rules::trie::DomainTrie` |
| `component/cidr` (`IpCidrSet`) | Fast IPv4/IPv6 CIDR lookup set (`bart` / `netipx` in Go) | `mahoro_rules::cidr::CidrSet` |
| `component/geodata` / `component/mmdb` | V2Ray `geosite.dat`/`geoip.dat` & MaxMind `Country.mmdb`/`GeoLite2-ASN.mmdb` | `mahoro_rules::geo` / `mahoro_rules::mmdb` |
| `component/fakeip` (`Pool`) | Fake-IP allocation pool and reverse IP→domain lookup | `mahoro_dns::fakeip::FakeIpPool` |
| `dns.Resolver` (`dns/`) | Policy-driven DNS resolver (DoU/DoT/DoH/DoQ/DoH3, fallback-filter, nameserver-policy) | `mahoro_dns::Resolver` |
| `component/sniffer` | Protocol sniffer extracting domain from TLS ClientHello / HTTP Host / QUIC Initial | `mahoro_net::sniffer::Sniffer` |
| `component/dialer` | Outbound socket dialer with interface binding, routing mark, TFO, MPTCP, proxy chaining | `mahoro_net::dialer::Dialer` |
| `component/process` | Cross-platform socket-to-process (name/path/UID/package) lookup | `mahoro_net::process::ProcessFinder` |
| `tunnel.Tunnel` (`tunnel/`) | Central TCP/UDP dispatch loop: sniff → resolve → match rules → dial outbound → relay & track stats | `mahoro_core::tunnel::Tunnel` |
| `tunnel/statistic` (`DefaultManager`) | Live connection registry & global upload/download traffic counters | `mahoro_core::stats::ConnectionManager` |
| `adapter/outboundgroup` | Proxy groups: `Selector`, `URLTest`, `Fallback`, `LoadBalance` | `mahoro_outbound::group::{Selector, UrlTest, Fallback, LoadBalance}` |
| `adapter/provider` (`ProxyProvider`) | Dynamic remote/file proxy subscription provider with healthcheck & filter/override | `mahoro_outbound::provider::ProxyProvider` |
| `listener/` & `listener/inbound` | Inbound listeners (HTTP, SOCKS, Mixed, Redir, TProxy, TUN, protocol servers) | `mahoro_inbound::Listener` / `mahoro_tun::TunInbound` |
| `hub/executor` & `hub/route` | Config lifecycle executor & External Controller REST/WS/UI/DoH HTTP server | `mahoro_core::executor` / `mahoro_api::Server` |
| `component/profile/cachefile` (`bbolt`) | Persistent cache for selected proxies, FakeIP leases, and `/storage/{key}` | `mahoro_core::cache::CacheStore` (`redb`, `mahoro-cache.redb`) |
| `component/age` | Age config encryption/decryption & CLI subcommand | `mahoro_crypto::age` |
| `component/generator` | Key/UUID/password generator CLI subcommand (`generate`) | `mahoro_crypto::generator` |
| `constant/features` | Compile-time build tag registry (`with_gvisor`, `low_memory`, `cmfa`, etc.) | `mahoro_common::features` (Cargo features) |
