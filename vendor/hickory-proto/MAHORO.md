# Hickory Proto 0.26.4 in Mahoro

This directory contains the Hickory Proto 0.26.4 release source. [Crates.io package](https://crates.io/crates/hickory-proto/0.26.4) · [Upstream revision 12fd043](https://github.com/hickory-dns/hickory-dns/commit/12fd043e6b3a7d56c5a53170ed0e7c6517cb96aa)

The local patch backports ALPN byte storage. It retains the 0.26 decoder's length checks and updates both zone-file parsers to construct the byte representation. Mahoro's controller formats the raw bytes for `/dns/query`. [Upstream revision 8d87448](https://github.com/hickory-dns/hickory-dns/commit/8d8744871a073124bc34234c81217dd525c861b9)

The vendored EasyTier core also uses `RData::from_tokens` and the zone `Lexer` to parse relative names and quoted fields without accepting trailing tokens. These APIs are exposed without changing their parsing rules.

The workspace and the Front Door both use this package. Retire the local patch once the release supports byte-valued ALPN and EasyTier no longer needs the parser visibility changes.
