# ShadowQUIC Unicode server names

Mahoro vendors [rustls-jls 1.3.8](https://crates.io/crates/rustls-jls/1.3.8) from [revision 02385e6](https://github.com/spongebob888/rustls-jls/tree/02385e6fade979e14241b6931b74242d21e26688/rustls). The published archive has SHA-256 `297de704c8ad4a98aa332b7c965e1140fa60b80960eae1ad78ec8450e2d80ae7`. The upstream licenses are included.

The pinned Go client [removes trailing dots](https://github.com/MetaCubeX/jls-tls/blob/67adc0e2f796/handshake_client.go) and sends the original UTF-8 name. The [JLS server](https://github.com/MetaCubeX/jls-tls/blob/67adc0e2f796/jls.go) compares the received name with its configured upstream name byte for byte. Converting both to Punycode would let distinct names match.

The local changes preserve the original bytes during ClientHello serialization, transcript hashing and JLS authentication. The separate DNS identity used by Quinn and rustls must pass IDNA conversion and DNS validation. Only a QUIC server with JLS enabled accepts the UTF-8 variant. The TCP and non-JLS paths keep their DNS requirements.

[Loopback comparison](../../rust/app-cases/shadowquic-unicode-sni-parity.py) · [TLS boundary test](../../crates/mahoro-tls/src/jls.rs)
