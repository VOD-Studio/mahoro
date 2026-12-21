# EasyTier protobuf bindings

This is [easytier-proto 2.7.0 at 2abb1676](https://github.com/EasyTier/EasyTier/tree/2abb1676b475947e46c527b57acc5f296cb48482/easytier-proto), the same revision as Mahoro's easytier-core. The upstream license is included here.

The manifest expands the original workspace settings and uses zip 9 with DEFLATE for the Windows protoc download. The Rust sources, code generator and protobuf definitions match the pinned revision apart from trailing whitespace. Both easytier-core and mahoro-outbound use this directory so they share the same protobuf types.

Switch both crates back to the same upstream revision when the DNS and zip patches are no longer needed.
