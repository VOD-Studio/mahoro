# EasyTier core

This is [easytier-core 2.7.0 at 2abb1676](https://github.com/EasyTier/EasyTier/tree/2abb1676b475947e46c527b57acc5f296cb48482/easytier-core), the same revision as Mahoro's easytier-proto. The upstream license is included here.

The manifest expands the upstream workspace settings, uses the sibling easytier-proto and pins Mahoro's patched hickory-proto 0.26.4 instead of 0.25.2. `src/config/dns.rs` uses Hickory's token parser and zone lexer to keep relative names, strict RDATA consumption and long quoted non-TXT fields intact.

Instance change notifications and portal client updates are gated with their `web-client` consumer. The manager tests import `ConfigLoader` independently so they also build with Mahoro's features.

Management timestamps use `time` and the protobuf RFC 3339 formatter instead of `chrono`. Standalone tests use the same Hickory and Reed-Solomon patches as Mahoro.

Remove this directory when the pinned EasyTier revision supports Mahoro's Hickory version and no longer requires `chrono`. Remove the Hickory parser visibility changes with it.
